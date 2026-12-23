import { legacyIntel, legacyNvidia } from '../compat/verifiers';
import type {
  CpuVerifiers,
  GatewayAttestationVerifiers,
  GpuVerifiers,
  ModelAttestationVerifiers,
  VerifyGatewayAttestationParams,
  VerifyModelAttestationParams,
} from '../types/verification';
import { inputError } from '../utils/errors';
import {
  createDefaultAmdCpuVerifier,
  localAmdCpuVerifier,
} from '../hardware/amd';
import {
  createDefaultIntelCpuVerifier,
  localQuoteVerifier,
} from '../hardware/intel';
import {
  createDefaultNvidiaGpuVerifier,
  localGpuVerifier,
} from '../hardware/nvidia';

// Each client or standalone verification owns its hardware caches.
export type DefaultVerifiers = CpuVerifiers & GpuVerifiers;

function configuredIntel(
  verifiers?: GatewayAttestationVerifiers | ModelAttestationVerifiers,
) {
  const cpu = verifiers?.cpu;
  return cpu?.intel?.bind(cpu) ?? legacyIntel(verifiers);
}

function configuredNvidia(verifiers?: ModelAttestationVerifiers) {
  const gpu = verifiers?.gpu;
  return gpu?.nvidia?.bind(gpu) ?? legacyNvidia(verifiers);
}

export function resolveCpuChecks(
  {
    policy,
    verifiers,
    collateral,
  }: VerifyGatewayAttestationParams | VerifyModelAttestationParams,
  defaults: DefaultVerifiers,
) {
  const local = collateral?.cpu;
  if (
    collateral !== undefined &&
    (!local || configuredIntel(verifiers) || verifiers?.cpu?.amd)
  )
    throw inputError({ field: 'collateral', reason: 'invalid_collateral' });
  return { policy, verifiers, defaults, collateral: local };
}

export type CpuChecks = ReturnType<typeof resolveCpuChecks>;

// Resolve only the hardware present in the report. A caller may initialize a verifier on demand.
export function intelVerifier({ collateral, verifiers, defaults }: CpuChecks) {
  if (collateral) return localQuoteVerifier(collateral);
  const custom = configuredIntel(verifiers);
  if (custom) return custom;
  defaults.intel ??= createDefaultIntelCpuVerifier();
  return defaults.intel;
}

export function amdVerifier({ collateral, verifiers, defaults }: CpuChecks) {
  if (collateral) return localAmdCpuVerifier(collateral);
  const cpu = verifiers?.cpu;
  const custom = cpu?.amd;
  if (custom) return custom.bind(cpu);
  defaults.amd ??= createDefaultAmdCpuVerifier();
  return defaults.amd;
}

export function resolveModelChecks(
  params: VerifyModelAttestationParams,
  defaults: DefaultVerifiers,
) {
  const { attestation, verifiers, collateral } = params;
  const cpu = resolveCpuChecks(params, defaults);
  if (collateral && configuredNvidia(verifiers))
    throw inputError({ field: 'collateral', reason: 'invalid_collateral' });
  const report = attestation.composeManagerAttestation;
  const managerCollateral = collateral?.composeManager;
  if (managerCollateral && !report)
    throw inputError({
      field: 'attestation.composeManagerAttestation',
      reason: 'invalid_collateral',
    });

  // Missing local Manager material leaves the optional report unverified.
  const manager =
    report && (!collateral || managerCollateral)
      ? {
          attestation: report,
          cpu: { ...cpu, collateral: managerCollateral },
        }
      : undefined;
  return {
    cpu,
    manager,
    resolveNvidia() {
      if (collateral) return localGpuVerifier(collateral.gpu);
      const custom = configuredNvidia(verifiers);
      if (custom) return custom;
      defaults.nvidia ??= createDefaultNvidiaGpuVerifier();
      return defaults.nvidia;
    },
  };
}
