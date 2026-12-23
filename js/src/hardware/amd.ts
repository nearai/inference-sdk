import { Buffer } from 'buffer';
import type { CpuCollateral } from '../types/collateral';
import type {
  AmdCpuVerifier,
  CreateDefaultAmdCpuVerifierParams,
  SnpReportEvidence,
  SnpReportVerificationResult,
} from '../types/verification';
import { fetchSnpCollateral } from './snp-collateral';
import { VerifiedCache } from './verified-cache';
import { validateVerifierUrl } from '../utils/common';
import { AMD_KDS_API_URL } from '../utils/consts';
import {
  inputError,
  VerificationError,
  wrapVerificationError,
} from '../utils/errors';
import { evaluate } from './snp-tdx-verifier';

export type EncodedSnpEvidence = {
  report: string;
  cert_chain: string[];
};

function encodeEvidence(evidence: SnpReportEvidence): EncodedSnpEvidence {
  return {
    report: Buffer.from(evidence.report).toString('hex'),
    cert_chain: evidence.certChain.map((cert) =>
      Buffer.from(cert).toString('hex'),
    ),
  };
}

export async function parseSnpCollateralParams({
  report,
  cert_chain,
}: EncodedSnpEvidence) {
  const paths = await evaluate<{
    crl_path: string;
    vcek_path: string | null;
    chain_path: string | null;
  }>({ op: 'snp_collateral_paths', report, cert_chain });
  return {
    crlPath: paths.crl_path,
    ...(paths.vcek_path && paths.chain_path
      ? { vcekPath: paths.vcek_path, chainPath: paths.chain_path }
      : {}),
  };
}

async function verifyWithCollateral(
  evidence: EncodedSnpEvidence,
  crl: string,
  vcek?: string,
  chain?: string,
): Promise<SnpReportVerificationResult> {
  const claims = await evaluate<{
    report_data: string;
    host_data: string;
    measurement: string;
  }>({
    op: 'verify_snp_report',
    ...evidence,
    crl,
    vcek,
    chain,
    now: Math.floor(Date.now() / 1000),
  });
  return {
    reportData: Buffer.from(claims.report_data, 'hex'),
    hostData: Buffer.from(claims.host_data, 'hex'),
    measurement: Buffer.from(claims.measurement, 'hex'),
  };
}

async function loadSnpCollateral(
  evidence: EncodedSnpEvidence,
  kdsUrl: string,
  cache = new VerifiedCache<string>(),
) {
  validateVerifierUrl(kdsUrl, 'kdsUrl');
  const base = kdsUrl.replace(/\/+$/, '');
  const { crlPath, vcekPath, chainPath } =
    await parseSnpCollateralParams(evidence);
  const [crl, vcek, chain] = await Promise.all([
    fetchSnpCollateral(base + crlPath, cache),
    vcekPath ? fetchSnpCollateral(base + vcekPath, cache) : undefined,
    chainPath ? fetchSnpCollateral(base + chainPath, cache) : undefined,
  ]);
  return { crl, vcek, chain };
}

export async function fetchAmdCollateral(
  evidence: EncodedSnpEvidence,
  kdsUrl = AMD_KDS_API_URL,
): Promise<CpuCollateral> {
  const { crl, vcek, chain } = await loadSnpCollateral(evidence, kdsUrl);
  const collateral = { crl: new Uint8Array(Buffer.from(crl.value, 'hex')) };
  if (!vcek || !chain) return { kind: 'amd', collateral };
  return {
    kind: 'amd',
    collateral: {
      ...collateral,
      vcek: new Uint8Array(Buffer.from(vcek.value, 'hex')),
      chain: new Uint8Array(Buffer.from(chain.value, 'hex')),
    },
  };
}

/** Verify AMD SEV-SNP reports using the selected KDS service. */
export function createDefaultAmdCpuVerifier({
  kdsUrl = AMD_KDS_API_URL,
}: CreateDefaultAmdCpuVerifierParams = {}): AmdCpuVerifier {
  const cache = new VerifiedCache<string>();
  return async (evidence) => {
    const encoded = encodeEvidence(evidence);
    const { crl, vcek, chain } = await loadSnpCollateral(
      encoded,
      kdsUrl,
      cache,
    );
    try {
      const result = await verifyWithCollateral(
        encoded,
        crl.value,
        vcek?.value,
        chain?.value,
      );
      cache.remember(crl);
      if (vcek) cache.remember(vcek);
      if (chain) cache.remember(chain);
      return result;
    } catch (error) {
      if (
        error instanceof VerificationError &&
        error.cause instanceof Error &&
        error.cause.message === 'AMD CRL outside validity period'
      ) {
        cache.evict(crl);
      }
      throw error;
    }
  };
}

export function localAmdCpuVerifier(cpu: CpuCollateral): AmdCpuVerifier {
  return async (evidence) => {
    const data = cpu.kind === 'amd' ? cpu.collateral : undefined;
    const detached = evidence.certChain.length === 0;
    if (
      !data?.crl?.length ||
      (detached
        ? !data.vcek?.length || !data.chain?.length
        : data.vcek !== undefined || data.chain !== undefined)
    ) {
      throw inputError({
        field: 'collateral.cpu',
        reason: 'invalid_collateral',
      });
    }
    return verifyWithCollateral(
      encodeEvidence(evidence),
      Buffer.from(data.crl).toString('hex'),
      data.vcek && Buffer.from(data.vcek).toString('hex'),
      data.chain && Buffer.from(data.chain).toString('hex'),
    );
  };
}

export type SnpClaims = {
  kind: 'sev-snp';
  report_data: string;
  host_data: string;
  measurement: string;
};

export async function verifySnpReport(
  proof: EncodedSnpEvidence,
  verifier: AmdCpuVerifier,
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
