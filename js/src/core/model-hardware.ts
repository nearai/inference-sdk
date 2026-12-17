import { Buffer } from 'buffer';
import type { ModelAttestation } from '../types/attestation-model';
import type {
  ModelAttestationPolicy,
  TcbStatus,
  TdxQuoteVerifier,
} from '../types/verification';
import type { VerificationFailure } from '../utils/errors';
import {
  inputError,
  VerificationError,
  wrapVerificationError,
} from '../utils/errors';
import { verifyDstackDeployment, verifyTdxQuote } from './dstack-attestation';
import {
  cacheVerifiedSnpCollateral,
  evictSnpCrl,
  fetchSnpCollateral,
} from './snp-collateral';

type Prepared =
  | { kind: 'tdx'; quote: string }
  | {
      kind: 'sev-snp';
      crl_path: string;
      vcek_path: string | null;
      chain_path: string | null;
    };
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
  snp_launch_measurement: string | null;
  os_image_hash: string | null;
  compose_hash: string | null;
};

let compiled: Promise<WebAssembly.Module> | undefined;
async function evaluate<T>(request: object): Promise<T> {
  try {
    compiled ??= import('../wasm/snp-tdx-verifier.wasm').then(
      ({ default: bytes }) => WebAssembly.compile(bytes),
    );
    const { exports } = await WebAssembly.instantiate(await compiled);
    const { memory, alloc, run } = exports as {
      memory: WebAssembly.Memory;
      alloc: (size: number) => number;
      run: (offset: number, size: number) => bigint;
    };
    const input = new TextEncoder().encode(JSON.stringify(request));
    const offset = alloc(input.length);
    new Uint8Array(memory.buffer, offset, input.length).set(input);
    const output = run(offset, input.length);
    const data = new Uint8Array(
      memory.buffer,
      Number(output >> 32n),
      Number(output & 0xffffffffn),
    );
    const response = JSON.parse(new TextDecoder().decode(data)) as
      | { result: T }
      | { error: string; check?: { code: string; reason: string } };
    if ('error' in response) {
      const { check } = response;
      if (check) {
        const details =
          check.code === 'binding.report_data_mismatch'
            ? { source: 'dstackAttestation' }
            : { reason: check.reason };
        throw new VerificationError({
          code: check.code,
          details,
        } as VerificationFailure);
      }
      throw new Error(response.error);
    }
    return response.result;
  } catch (cause) {
    throw wrapVerificationError(
      {
        code: 'quote.verification_failed',
        details: { reason: 'invalid_quote' },
      },
      cause,
    );
  }
}

function prepareModel(attestation: string | undefined) {
  return attestation === undefined
    ? undefined
    : evaluate<Prepared>({ op: 'prepare', attestation });
}

/** Read the unverified TDX quote for Intel collateral lookup. */
export async function modelIntelQuote(
  model: ModelAttestation,
): Promise<string> {
  const proof = await prepareModel(model.dstackAttestation);
  if (!proof) return model.intelQuote;
  if (proof.kind !== 'tdx')
    throw inputError({ field: 'collateral.cpu', reason: 'invalid_collateral' });
  return proof.quote;
}

export async function verifyModelHardware(
  model: ModelAttestation,
  policy?: ModelAttestationPolicy,
  verifier?: TdxQuoteVerifier,
  offline = false,
) {
  const attestation = model.dstackAttestation;
  const prepared = prepareModel(attestation);
  if (!prepared) {
    const quote = await verifyTdxQuote({
      intelQuote: model.intelQuote,
      policy,
      verifier,
    });
    const deployment = await verifyDstackDeployment({
      quote,
      attestation: model,
      signer: model.signer,
    });
    return {
      reportData: quote.reportData,
      tcbStatus: quote.tcbStatus,
      advisoryIds: quote.advisoryIds,
      measurements: deployment.runtimeMeasurements,
    };
  }
  const proof = await prepared;
  let claims: TdxClaims | SnpClaims;
  let tcbStatus: TcbStatus = 'UpToDate';
  let advisoryIds: readonly string[] = [];
  if (proof.kind === 'tdx') {
    const quote = await verifyTdxQuote({
      intelQuote: proof.quote,
      policy,
      verifier,
    });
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
    if (offline)
      throw inputError({
        field: 'collateral.cpu',
        reason: 'invalid_collateral',
      });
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
    const [crl, vcek, chain] = await Promise.all([
      fetchSnpCollateral(proof.crl_path),
      proof.vcek_path ? fetchSnpCollateral(proof.vcek_path) : undefined,
      proof.chain_path ? fetchSnpCollateral(proof.chain_path) : undefined,
    ]);
    try {
      claims = await evaluate<SnpClaims>({
        op: 'verify_snp_report',
        attestation,
        crl: crl.value,
        vcek: vcek?.value,
        chain: chain?.value,
        now: Math.floor(Date.now() / 1000),
      });
    } catch (error) {
      if (
        error instanceof VerificationError &&
        error.cause instanceof Error &&
        error.cause.message === 'AMD CRL outside validity period'
      ) {
        evictSnpCrl(crl);
      }
      throw error;
    }
    cacheVerifiedSnpCollateral(crl, vcek, chain);
  }
  const measured = await evaluate<Measurements>({
    op: 'verify_deployment',
    attestation,
    claims,
    app_compose: model.appCompose,
  });
  return {
    reportData: Buffer.from(claims.report_data, 'hex'),
    tcbStatus,
    advisoryIds,
    measurements: {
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
