import type { AttestationEvidence } from '../types/attestation-common';
import { type CpuChecks, intelVerifier } from './verifiers';
import type {
  AttestationPolicy,
  RuntimeMeasurements,
  TcbStatus,
  TdxBootMeasurements,
  VerifiedTdxQuote,
} from '../types/verification';
import { verifyIntelQuote } from '../hardware/intel';
import { VerificationError } from '../utils/errors';
import {
  requireReportDataLength,
  verifyAppComposeMrConfigBinding,
} from './bindings';
import { verifyAndReplayRtmr3 } from './event-log';

export type VerifiedCpu = {
  platform: 'tdx' | 'snp';
  reportData: Uint8Array;
  tcbStatus: TcbStatus;
  advisoryIds: readonly string[];
  bootMeasurements?: TdxBootMeasurements;
  verifyDeployment(appCompose: string): Promise<RuntimeMeasurements>;
};

const DEFAULT_ACCEPTED_TCB_STATUSES: readonly TcbStatus[] = [
  'UpToDate',
  'OutOfDate',
  'TDRelaunchAdvised',
];

/** Shared TDX verification and TCB policy for all report-data layouts. */
export async function verifyIntelCpu(
  intelQuote: string,
  checks: CpuChecks,
): Promise<VerifiedTdxQuote> {
  const quote = await verifyIntelQuote(intelQuote, intelVerifier(checks));
  if (quote.debugEnabled) {
    throw new VerificationError({
      code: 'policy.debug_enabled',
    });
  }
  requireTcbStatus(quote.tcbStatus, quote.advisoryIds, checks.policy);
  requireReportDataLength(quote.reportData);
  return quote;
}

export function requireTcbStatus(
  actual: TcbStatus,
  advisoryIds: readonly string[],
  policy?: AttestationPolicy,
) {
  const accepted = policy?.acceptedTcbStatuses ?? DEFAULT_ACCEPTED_TCB_STATUSES;
  if (!accepted.includes(actual)) {
    throw new VerificationError({
      code: 'policy.tcb_status_not_allowed',
      details: {
        actual,
        accepted: [...accepted],
        advisoryIds: [...advisoryIds],
      },
    });
  }
}

type NativeTdxEvidence = Pick<AttestationEvidence, 'intelQuote' | 'eventLog'>;

// Native TDX reports carry their event log separately from the quote.
export async function verifyNativeTdx(
  { intelQuote, eventLog }: NativeTdxEvidence,
  checks: CpuChecks,
): Promise<VerifiedCpu> {
  const quote = await verifyIntelCpu(intelQuote, checks);
  return {
    ...quote,
    platform: 'tdx',
    async verifyDeployment(appCompose) {
      const measurements = await verifyAndReplayRtmr3(eventLog, quote.rtMr3);
      await verifyAppComposeMrConfigBinding(
        appCompose,
        quote.mrConfigId,
        measurements.composeHash,
      );
      return measurements;
    },
  };
}
