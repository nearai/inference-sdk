import { Buffer } from 'buffer';
import type {
  ComposeManagerAttestation,
  VerifiedComposeManagerAttestation,
} from '../types/compose-manager';
import type {
  AttestationPolicy,
  IntelCpuVerifier,
  TdxBootMeasurements,
  RuntimeMeasurements,
} from '../types/verification';
import {
  requireByteLength,
  sha256,
  trimHexPrefix,
  utf8,
} from '../utils/common';
import { VerificationError } from '../utils/errors';
import {
  verifyReportDataClaim,
  verifyQuoteReportDataNonce,
  verifyReportedNonce,
} from './attestation-common';
import { verifyTdxQuote, verifyDstackDeployment } from './dstack-attestation';

type VerifyComposeManagerAttestationParams = {
  attestation: ComposeManagerAttestation;
  appCompose: string;
  modelTdx:
    | {
        bootMeasurements?: TdxBootMeasurements;
        measurements: RuntimeMeasurements;
      }
    | undefined;
  nonce: string;
  policy?: AttestationPolicy;
  tdxQuoteVerifier?: IntelCpuVerifier;
};

/**
 * Authenticate the action log and its freshness. Matching appCompose binds the
 * two reports to the same measured configuration, not a unique CVM instance.
 * Action entries are deployment requests, not successful/current-state claims.
 */
export async function verifyComposeManagerAttestation({
  attestation,
  appCompose,
  modelTdx,
  nonce,
  policy,
  tdxQuoteVerifier,
}: VerifyComposeManagerAttestationParams): Promise<VerifiedComposeManagerAttestation> {
  verifyReportedNonce({
    reportedNonce: attestation.nonce,
    nonce,
    source: 'composeManagerAttestation',
  });
  const quote = await verifyTdxQuote({
    intelQuote: attestation.intelQuote,
    policy,
    verifier: tdxQuoteVerifier,
  });
  verifyReportDataClaim(attestation.reportedQuoteData, quote.reportData);
  const reportData = verifyQuoteReportDataNonce({
    reportData: quote.reportData,
    nonce,
  });

  // Keep unknown string-valued action fields in the hash. The wire schema
  // preserves them; dropping them during domain mapping would change the log.
  // Serialize sorted entries directly: JSON.stringify(object) would reorder
  // integer-like keys numerically, unlike the server's lexical key order.
  const actionsJson = `[${attestation.actions
    .map((action) => {
      const fields = Object.entries(action)
        .sort(([left], [right]) => Buffer.compare(utf8(left), utf8(right)))
        .map(
          ([key, value]) => `${JSON.stringify(key)}:${JSON.stringify(value)}`,
        );
      return `{${fields.join(',')}}`;
    })
    .join(',')}]`;
  const actionsHash = await sha256(utf8(actionsJson));
  const reportedHash = requireByteLength({
    value: attestation.actionsHash,
    byteLength: 32,
    label: 'composeManagerAttestation.actionsHash',
  });
  if (
    !actionsHash.equals(reportedHash) ||
    !reportData.subarray(0, 32).equals(actionsHash)
  ) {
    throw new VerificationError({
      code: 'binding.compose_manager_actions_mismatch',
    });
  }

  const { runtimeMeasurements } = await verifyDstackDeployment({
    attestation: { appCompose, eventLog: attestation.eventLog },
    quote,
  });
  if (
    modelTdx &&
    (!sameBootMeasurements(modelTdx.bootMeasurements, quote.bootMeasurements) ||
      !sameRuntimeMeasurements(modelTdx.measurements, runtimeMeasurements))
  ) {
    throw new VerificationError({
      code: 'binding.compose_manager_boot_mismatch',
    });
  }
  return {
    actions: attestation.actions,
    tcbStatus: quote.tcbStatus,
    advisoryIds: quote.advisoryIds,
    runtimeMeasurements,
  };
}

function sameBootMeasurements(
  model: TdxBootMeasurements | undefined,
  manager: TdxBootMeasurements | undefined,
): boolean {
  if (!model || !manager) return model === manager;
  return (['mrTd', 'rtMr0', 'rtMr1', 'rtMr2'] as const).every(
    (key) =>
      model[key].length === 48 &&
      Buffer.from(model[key]).equals(Buffer.from(manager[key])),
  );
}

function sameRuntimeMeasurements(
  model: RuntimeMeasurements,
  manager: RuntimeMeasurements,
): boolean {
  return (['appId', 'mrKms', 'osImageHash'] as const).every((key) => {
    const a = model[key],
      b = manager[key];
    if (a === undefined || b === undefined) return a === b;
    return trimHexPrefix(a).toLowerCase() === trimHexPrefix(b).toLowerCase();
  });
}
