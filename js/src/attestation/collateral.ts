import { verifyGpuNonce, verifyReportedNonce } from './bindings';
import { prepareDstack } from './dstack';
import type { ModelAttestation } from '../types/attestation-model';
import type { FetchedGatewayAttestation } from '../types/cloud-api';
import type { GatewayCollateral, ModelCollateral } from '../types/collateral';
import type {
  CreateDefaultAmdCpuVerifierParams,
  CreateDefaultIntelCpuVerifierParams,
  CreateDefaultNvidiaGpuVerifierParams,
  ModelClientBinding,
} from '../types/verification';
import { fetchAmdCollateral, parseSnpCollateralParams } from '../hardware/amd';
import {
  fetchIntelCollateral,
  parseIntelCollateralParams,
} from '../hardware/intel';
import { fetchNvidiaCollateral } from '../hardware/nvidia';
import { inputError } from '../utils/errors';

async function modelProof(model: ModelAttestation) {
  return model.dstackAttestation === undefined
    ? { kind: 'tdx' as const, quote: model.intelQuote }
    : prepareDstack(model.dstackAttestation);
}

type IntelParams = ReturnType<typeof parseIntelCollateralParams>;

export type ModelCollateralParams = {
  cpu:
    | ({ kind: 'intel' } & IntelParams)
    | { kind: 'amd'; crlPath: string; vcekPath?: string; chainPath?: string };
  composeManager?: IntelParams;
};

/** Read the model CPU lookup parameters without parsing the manager quote. */
export async function parseModelCpuCollateralParams(
  model: ModelAttestation,
): Promise<ModelCollateralParams['cpu']> {
  const proof = await modelProof(model);
  return proof.kind === 'tdx'
    ? { kind: 'intel', ...parseIntelCollateralParams(proof.quote) }
    : { kind: 'amd', ...(await parseSnpCollateralParams(proof)) };
}

/** Read unverified CPU and manager lookup parameters without fetching collateral. */
export async function parseModelCollateralParams(
  model: ModelAttestation,
): Promise<ModelCollateralParams> {
  const cpu = await parseModelCpuCollateralParams(model);
  const manager = model.composeManagerAttestation;
  return manager
    ? { cpu, composeManager: parseIntelCollateralParams(manager.intelQuote) }
    : { cpu };
}

/** Read the unverified TDX quote for Intel collateral lookup. */
export async function modelIntelQuote(
  model: ModelAttestation,
): Promise<string> {
  const proof = await modelProof(model);
  if (proof.kind !== 'tdx')
    throw inputError({ field: 'collateral.cpu', reason: 'invalid_collateral' });
  return proof.quote;
}

/** Vendor sources only. The JWKS endpoint must be independently trusted. */
export type HardwareSources = CreateDefaultIntelCpuVerifierParams &
  CreateDefaultAmdCpuVerifierParams &
  CreateDefaultNvidiaGpuVerifierParams;

export type FetchGatewayCollateralParams = FetchedGatewayAttestation;

export type FetchModelCollateralParams = {
  attestation: ModelAttestation;
  clientBinding: ModelClientBinding;
};

/** Prepare local inputs. Authenticate the evidence with verifyGatewayAttestation. */
export async function fetchGatewayCollateral(
  { attestation, clientBinding }: FetchGatewayCollateralParams,
  sources: HardwareSources = {},
): Promise<GatewayCollateral> {
  verifyReportedNonce({
    reportedNonce: attestation.nonce,
    nonce: clientBinding.nonce,
  });
  return {
    cpu: await fetchIntelCollateral(attestation.intelQuote, sources.pccsUrl),
  };
}

/** Prepare materials for one model report, including its optional Manager and GPU. */
export async function fetchModelCollateral(
  { attestation, clientBinding }: FetchModelCollateralParams,
  sources: HardwareSources = {},
): Promise<ModelCollateral> {
  const { nonce } = clientBinding;
  const { composeManagerAttestation: manager, nvidiaPayload } = attestation;
  verifyReportedNonce({ reportedNonce: attestation.nonce, nonce });
  if (manager)
    verifyReportedNonce({
      reportedNonce: manager.nonce,
      nonce,
      source: 'composeManagerAttestation',
    });
  if (nvidiaPayload !== undefined) verifyGpuNonce(nvidiaPayload, nonce);

  const proof = await modelProof(attestation);
  const [cpu, composeManager, gpu] = await Promise.all([
    proof.kind === 'tdx'
      ? fetchIntelCollateral(proof.quote, sources.pccsUrl)
      : fetchAmdCollateral(proof, sources.kdsUrl),
    manager && fetchIntelCollateral(manager.intelQuote, sources.pccsUrl),
    nvidiaPayload === undefined
      ? undefined
      : fetchNvidiaCollateral(nvidiaPayload, nonce, sources),
  ]);
  return {
    cpu,
    ...(composeManager && { composeManager }),
    ...(gpu && { gpu }),
  };
}
