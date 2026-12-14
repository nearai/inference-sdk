import { Buffer } from 'buffer';
import type { ModelAttestation } from '../types/attestation-model';
import type {
  ModelAttestationPolicy,
  TcbStatus,
  TdxQuoteVerifier,
} from '../types/verification';
import type { VerificationFailure } from '../utils/errors';
import { VerificationError, wrapVerificationError } from '../utils/errors';
import bytes from '../wasm/snp-tdx-verifier.wasm';
import { verifyTdxQuote, verifyDstackDeployment } from './dstack-attestation';

type Prepared = { report_data: string } & (
  | { kind: 'tdx'; quote: string }
  | {
      kind: 'sev-snp';
      crl_path: string;
      vcek_path: string | null;
      chain_path: string | null;
    }
);
type Measurements = {
  snp_launch_measurement: string | null;
  os_image_hash: string | null;
  compose_hash: string | null;
};

let compiled: Promise<WebAssembly.Module> | undefined;
async function evaluate<T>(request: object): Promise<T> {
  try {
    compiled ??= WebAssembly.compile(bytes);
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

async function collateral(path: string) {
  try {
    const response = await fetch(new URL(path, 'https://kdsintf.amd.com'), {
      signal: AbortSignal.timeout(15000),
      credentials: 'omit',
      redirect: 'error',
    });
    if (!response.ok) throw new Error(String(response.status));
    return Buffer.from(await response.arrayBuffer()).toString('hex');
  } catch (cause) {
    throw wrapVerificationError(
      { code: 'quote.collateral_unavailable', retryable: true },
      cause,
    );
  }
}

export async function verifyModelHardware(
  model: ModelAttestation,
  policy?: ModelAttestationPolicy,
  verifier?: TdxQuoteVerifier,
) {
  if (model.dstackAttestation === undefined) {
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
  const request = {
    attestation: model.dstackAttestation,
    app_compose: model.appCompose,
  };
  const proof = await evaluate<Prepared>({ ...request, op: 'prepare' });
  const reportData = Buffer.from(proof.report_data, 'hex');
  let measured: Measurements;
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
    measured = await evaluate<Measurements>({
      ...request,
      op: 'verify_tdx',
      report_data: quote.reportData.toString('hex'),
      mr_config_id: quote.mrConfigId.toString('hex'),
      rtmr3: quote.rtMr3.toString('hex'),
    });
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
    const [crl, vcek, chain] = await Promise.all([
      collateral(proof.crl_path),
      proof.vcek_path ? collateral(proof.vcek_path) : undefined,
      proof.chain_path ? collateral(proof.chain_path) : undefined,
    ]);
    measured = await evaluate<Measurements>({
      ...request,
      op: 'verify_snp',
      crl,
      vcek,
      chain,
      now: Math.floor(Date.now() / 1000),
    });
  }
  return {
    reportData,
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
