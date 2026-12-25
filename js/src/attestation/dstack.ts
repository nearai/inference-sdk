import { Buffer } from 'buffer';
import type { VerifiedTdxQuote } from '../types/verification';
import {
  verifySnpReport,
  type SnpClaims,
  type EncodedSnpEvidence,
} from '../hardware/amd';
import { evaluate } from '../hardware/snp-tdx-verifier';
import { amdVerifier, type CpuChecks } from './verifiers';
import { type VerifiedCpu, requireTcbStatus, verifyIntelCpu } from './cpu';

type Prepared =
  { kind: 'tdx'; quote: string } | ({ kind: 'sev-snp' } & EncodedSnpEvidence);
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

export function prepareDstack(attestation: string) {
  return evaluate<Prepared>({ op: 'prepare', attestation });
}

/** A dstack envelope carries its own deployment data for either CPU. */
export async function verifyDstack(
  attestation: string,
  checks: CpuChecks,
): Promise<VerifiedCpu> {
  const proof = await prepareDstack(attestation);
  if (proof.kind === 'tdx') {
    const quote = await verifyIntelCpu(proof.quote, checks);
    return {
      ...quote,
      platform: 'tdx',
      verifyDeployment: (appCompose) =>
        verifyEnvelope(attestation, tdxClaims(quote), appCompose),
    };
  }

  const tcbStatus = 'UpToDate';
  requireTcbStatus(tcbStatus, [], checks.policy);
  const claims = await verifySnpReport(proof, amdVerifier(checks));
  return {
    platform: 'snp',
    reportData: Buffer.from(claims.report_data, 'hex'),
    tcbStatus,
    advisoryIds: [],
    verifyDeployment: (appCompose) =>
      verifyEnvelope(attestation, claims, appCompose),
  };
}

function tdxClaims(quote: VerifiedTdxQuote): TdxClaims {
  return {
    kind: 'tdx',
    report_data: quote.reportData.toString('hex'),
    mr_config_id: quote.mrConfigId.toString('hex'),
    rtmr3: quote.rtMr3.toString('hex'),
  };
}

async function verifyEnvelope(
  attestation: string,
  claims: TdxClaims | SnpClaims,
  appCompose: string,
) {
  const measured = await evaluate<Measurements>({
    op: 'verify_deployment',
    attestation,
    claims,
    app_compose: appCompose,
  });
  return {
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
  };
}
