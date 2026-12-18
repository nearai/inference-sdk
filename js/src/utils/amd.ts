import { Buffer } from 'buffer';
import type { CpuCollateral } from '../types/collateral';
import type {
  AmdCpuVerifier,
  CreateDefaultAmdCpuVerifierParams,
  SnpReportEvidence,
  SnpReportVerificationResult,
} from '../types/verification';
import {
  cacheVerifiedSnpCollateral,
  evictSnpCrl,
  fetchSnpCollateral,
} from '../core/snp-collateral';
import { validateVerifierUrl } from './common';
import { AMD_KDS_API_URL } from './consts';
import { inputError, VerificationError } from './errors';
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

/** Verify AMD SEV-SNP reports using the selected KDS service. */
export function createDefaultAmdCpuVerifier({
  kdsUrl = AMD_KDS_API_URL,
}: CreateDefaultAmdCpuVerifierParams = {}): AmdCpuVerifier {
  const base = kdsUrl.replace(/\/+$/, '');
  return async (evidence) => {
    validateVerifierUrl(kdsUrl, 'kdsUrl');
    const encoded = encodeEvidence(evidence);
    const { crlPath, vcekPath, chainPath } =
      await parseSnpCollateralParams(encoded);
    const [crl, vcek, chain] = await Promise.all([
      fetchSnpCollateral(base + crlPath),
      vcekPath ? fetchSnpCollateral(base + vcekPath) : undefined,
      chainPath ? fetchSnpCollateral(base + chainPath) : undefined,
    ]);
    try {
      const result = await verifyWithCollateral(
        encoded,
        crl.value,
        vcek?.value,
        chain?.value,
      );
      cacheVerifiedSnpCollateral(crl, vcek, chain);
      return result;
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
