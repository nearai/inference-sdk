import { createDefaultIntelCpuVerifier } from '../hardware/intel';
import { createDefaultNvidiaGpuVerifier } from '../hardware/nvidia';
import type { InferenceConfigInput } from '../types/inference-client';
import type {
  GatewayAttestationVerifiers,
  CreateDefaultIntelCpuVerifierParams,
  CreateDefaultNvidiaGpuVerifierParams,
  IntelCpuVerifier,
  ModelAttestationVerifiers,
  NvidiaGpuVerifier,
} from '../types/verification';

type Verifiers = GatewayAttestationVerifiers | ModelAttestationVerifiers;

export function legacyIntel(verifiers?: Verifiers) {
  return verifiers?.tdxQuote?.bind(verifiers);
}

export function legacyNvidia(verifiers?: ModelAttestationVerifiers) {
  return verifiers?.gpuEvidence?.bind(verifiers);
}

export function legacyDeployment(verifiers?: Verifiers) {
  return verifiers?.deployment?.bind(verifiers);
}

export function legacyModelPolicy(options: InferenceConfigInput) {
  return options.deploymentPolicy;
}

/** @deprecated Use IntelCpuVerifier. */
export type TdxQuoteVerifier = IntelCpuVerifier;
/** @deprecated Use NvidiaGpuVerifier. */
export type GpuEvidenceVerifier = NvidiaGpuVerifier;
/** @deprecated Use CreateDefaultIntelCpuVerifierParams. */
export type CreateTdxQuoteVerifierParams = CreateDefaultIntelCpuVerifierParams;
/** @deprecated Use CreateDefaultNvidiaGpuVerifierParams. */
export type CreateGpuEvidenceVerifierParams =
  CreateDefaultNvidiaGpuVerifierParams;

/** @deprecated Use createDefaultIntelCpuVerifier. */
export const createTdxQuoteVerifier = createDefaultIntelCpuVerifier;

/** @deprecated Use createDefaultNvidiaGpuVerifier. */
export const createGpuEvidenceVerifier = createDefaultNvidiaGpuVerifier;
