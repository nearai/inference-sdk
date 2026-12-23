import { Buffer } from 'buffer';
import type {
  ComposeManagerAttestation,
  VerifiedComposeManagerAttestation,
} from '../types/compose-manager';
import type {
  RuntimeMeasurements,
  TdxBootMeasurements,
} from '../types/verification';
import {
  requireByteLength,
  sha256,
  trimHexPrefix,
  utf8,
} from '../utils/common';
import { VerificationError } from '../utils/errors';
import {
  verifyQuoteReportDataNonce,
  verifyReportDataClaim,
  verifyReportedNonce,
} from './bindings';
import { verifyNativeTdx } from './cpu';
import type { CpuChecks } from './verifiers';

type VerifyComposeManagerAttestationParams = {
  attestation: ComposeManagerAttestation;
  appCompose: string;
  modelTdx:
    | {
        bootMeasurements?: TdxBootMeasurements;
        runtimeMeasurements: RuntimeMeasurements;
      }
    | undefined;
  nonce: string;
  cpu: CpuChecks;
};

/**
 * Authenticate the action log and its freshness. Matching boot measurements
 * establish a shared configuration. They do not identify a unique CVM instance.
 * Actions record deployment requests and do not attest to their outcome.
 */
export async function verifyComposeManagerAttestation({
  attestation,
  appCompose,
  modelTdx,
  nonce,
  cpu,
}: VerifyComposeManagerAttestationParams): Promise<VerifiedComposeManagerAttestation> {
  verifyReportedNonce({
    reportedNonce: attestation.nonce,
    nonce,
    source: 'composeManagerAttestation',
  });
  const verified = await verifyNativeTdx(attestation, cpu);
  verifyReportDataClaim(attestation.reportedQuoteData, verified.reportData);
  const reportData = verifyQuoteReportDataNonce({
    reportData: verified.reportData,
    nonce,
  });

  // Keep unknown string-valued action fields in the hash. The wire schema
  // preserves them; dropping them during domain mapping would change the log.
  // Serialize sorted entries directly: JSON.stringify(object) would reorder
  // integer-like keys numerically, unlike the server's lexical key order.
  const actions = structuredClone(attestation.actions);
  const actionsJson = `[${actions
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

  const runtimeMeasurements = await verified.verifyDeployment(appCompose);
  if (
    modelTdx &&
    (!sameBootMeasurements(
      modelTdx.bootMeasurements,
      verified.bootMeasurements,
    ) ||
      !sameRuntimeMeasurements(
        modelTdx.runtimeMeasurements,
        runtimeMeasurements,
      ))
  ) {
    throw new VerificationError({
      code: 'binding.compose_manager_boot_mismatch',
    });
  }
  return {
    actions,
    tcbStatus: verified.tcbStatus,
    advisoryIds: verified.advisoryIds,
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
    const a = model[key];
    const b = manager[key];
    if (a === undefined || b === undefined) return a === b;
    return trimHexPrefix(a).toLowerCase() === trimHexPrefix(b).toLowerCase();
  });
}
