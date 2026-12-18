import { Buffer } from 'buffer';
import type { ModelAttestation } from '../types/attestation-model';
import type {
  AmdCpuVerifier,
  CpuVerifiers,
  ModelAttestationPolicy,
  SnpReportVerificationResult,
  TcbStatus,
  TdxBootMeasurements,
} from '../types/verification';
import { parseIntelCollateralParams } from '../utils/intel';
import {
  createDefaultAmdCpuVerifier,
  parseSnpCollateralParams,
  type EncodedSnpEvidence,
} from '../utils/amd';
import { evaluate } from '../utils/snp-tdx-verifier';
import {
  inputError,
  VerificationError,
  wrapVerificationError,
} from '../utils/errors';
import { verifyDstackDeployment, verifyTdxQuote } from './dstack-attestation';

type Prepared =
  | { kind: 'tdx'; quote: string }
  | ({ kind: 'sev-snp' } & EncodedSnpEvidence);
type SnpClaims = {
  kind: 'sev-snp';
  report_data: string;
  host_data: string;
  measurement: string;
};
type TdxClaims = {
  kind: 'tdx';
  report_data: string;
  mr_config_id: string;
  rtmr3: string;
};
type Measurements = {
  app_id: string | null;
  mr_kms: string | null;
  instance_id: string | null;
  snp_launch_measurement: string | null;
  os_image_hash: string | null;
  compose_hash: string | null;
};

export function prepareModel(attestation: string) {
  return evaluate<Prepared>({ op: 'prepare', attestation });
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
  const proof =
    model.dstackAttestation === undefined
      ? { kind: 'tdx' as const, quote: model.intelQuote }
      : await prepareModel(model.dstackAttestation);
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
  if (model.dstackAttestation === undefined) return model.intelQuote;
  const proof = await prepareModel(model.dstackAttestation);
  if (proof.kind !== 'tdx')
    throw inputError({ field: 'collateral.cpu', reason: 'invalid_collateral' });
  return proof.quote;
}

async function verifySnpReport(
  proof: EncodedSnpEvidence,
  verifier: AmdCpuVerifier = createDefaultAmdCpuVerifier(),
): Promise<SnpClaims> {
  const evidence = {
    report: Buffer.from(proof.report, 'hex'),
    certChain: proof.cert_chain.map((cert) => Buffer.from(cert, 'hex')),
  };
  try {
    const result = await verifier(evidence);
    return {
      kind: 'sev-snp',
      report_data: snpField(result, 'reportData', 64),
      host_data: snpField(result, 'hostData', 32),
      measurement: snpField(result, 'measurement', 48),
    };
  } catch (cause) {
    throw wrapVerificationError(
      {
        code: 'quote.verification_failed',
        details: { reason: 'verifier_error' },
      },
      cause,
    );
  }
}

function snpField(
  result: SnpReportVerificationResult,
  path: keyof SnpReportVerificationResult,
  length: number,
): string {
  const bytes = result?.[path];
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== length) {
    throw new VerificationError({
      code: 'quote.invalid_result',
      details: {
        path,
        expected: `${length} bytes`,
        actual:
          bytes instanceof Uint8Array
            ? `${bytes.byteLength} bytes`
            : typeof bytes,
      },
    });
  }
  return Buffer.from(bytes.buffer, bytes.byteOffset, length).toString('hex');
}

export async function verifyModelHardware(
  model: ModelAttestation,
  policy?: ModelAttestationPolicy,
  cpu: CpuVerifiers = {},
) {
  const attestation = model.dstackAttestation;
  if (attestation === undefined) {
    const quote = await verifyTdxQuote({
      intelQuote: model.intelQuote,
      policy,
      verifier: cpu.intel,
    });
    const deployment = await verifyDstackDeployment({
      quote,
      attestation: model,
      signer: model.signer,
    });
    return {
      bootMeasurements: quote.bootMeasurements,
      reportData: quote.reportData,
      tcbStatus: quote.tcbStatus,
      advisoryIds: quote.advisoryIds,
      measurements: deployment.runtimeMeasurements,
    };
  }
  const proof = await prepareModel(attestation);
  let bootMeasurements: TdxBootMeasurements | undefined;
  let claims: TdxClaims | SnpClaims;
  let tcbStatus: TcbStatus = 'UpToDate';
  let advisoryIds: readonly string[] = [];
  if (proof.kind === 'tdx') {
    const quote = await verifyTdxQuote({
      intelQuote: proof.quote,
      policy,
      verifier: cpu.intel,
    });
    bootMeasurements = quote.bootMeasurements;
    if (quote.reportData.length !== 64) {
      throw new VerificationError({
        code: 'binding.report_data_invalid',
        details: {
          source: 'quoteReportData',
          reason: 'wrong_length',
          expectedBytes: 64,
          actualBytes: quote.reportData.length,
        },
      });
    }
    claims = {
      kind: 'tdx',
      report_data: quote.reportData.toString('hex'),
      mr_config_id: quote.mrConfigId.toString('hex'),
      rtmr3: quote.rtMr3.toString('hex'),
    };
    ({ tcbStatus, advisoryIds } = quote);
  } else {
    if (
      policy?.acceptedTcbStatuses &&
      !policy.acceptedTcbStatuses.includes(tcbStatus)
    ) {
      throw new VerificationError({
        code: 'policy.tcb_status_not_allowed',
        details: {
          actual: tcbStatus,
          accepted: [...policy.acceptedTcbStatuses],
          advisoryIds: [],
        },
      });
    }
    claims = await verifySnpReport(proof, cpu.amd);
  }
  const measured = await evaluate<Measurements>({
    op: 'verify_deployment',
    attestation,
    claims,
    app_compose: model.appCompose,
  });
  return {
    bootMeasurements,
    reportData: Buffer.from(claims.report_data, 'hex'),
    tcbStatus,
    advisoryIds,
    measurements: {
      ...(measured.app_id === null ? {} : { appId: measured.app_id }),
      ...(measured.mr_kms === null ? {} : { mrKms: measured.mr_kms }),
      ...(measured.instance_id === null
        ? {}
        : { instanceId: measured.instance_id }),
      ...(measured.snp_launch_measurement === null
        ? {}
        : { snpLaunchMeasurement: measured.snp_launch_measurement }),
      ...(measured.os_image_hash === null
        ? {}
        : { osImageHash: measured.os_image_hash }),
      ...(measured.compose_hash === null
        ? {}
        : { composeHash: measured.compose_hash }),
    },
  };
}
