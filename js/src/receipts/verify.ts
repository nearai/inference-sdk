import { isPqAlgorithm } from '../algorithms';
import { isPqModelKey, type ModelKey } from '../inference/model-key';
import type { Session } from '../session/gateway';
import type { SigningAlgo } from '../types/attestation-common';
import type { CompletionSignature } from '../types/chat';
import type { CompletionSignatureQuery } from '../types/cloud-api';
import type { VerifiedCompletionResult } from '../types/inference-client';
import type {
  ModelResponseContext,
  VerifiedGatewayAttestation,
  VerifiedModelAttestation,
} from '../types/verification';
import { VerificationError } from '../utils/errors';
import { verifyGatewayResponse, verifyModelResponse } from './signatures';
import { findModelAttestationsForSignature } from './signers';

export type SignerPolicy = 'gatewayOnly' | 'gatewayOrModel';

type ModelBinding = {
  selected?: VerifiedModelAttestation;
  key?: ModelKey;
  reports: readonly VerifiedModelAttestation[];
  ephemeral: boolean;
};

type ReceiptBinding = {
  signingAlgo: SigningAlgo;
  gateway: VerifiedGatewayAttestation;
  model?: ModelBinding;
  fetchSignature: (
    query: CompletionSignatureQuery,
  ) => Promise<CompletionSignature>;
};

export type WireExchange = {
  context?: ModelResponseContext;
  id: string;
  requestBody: Uint8Array;
  responseBody: Promise<Uint8Array>;
};

export type CapturedResponse = WireExchange & {
  binding: ReceiptBinding;
};

// Retain only the identities and signature lookup for this send, never the mutable session cache.
export function bindReceipt(
  { signingAlgo, evidence, route, fetchSignature }: Session,
  signerPolicy: SignerPolicy,
): ReceiptBinding {
  return {
    signingAlgo,
    gateway: evidence.gateway,
    model:
      route && signerPolicy === 'gatewayOrModel'
        ? {
            selected: route.selected,
            reports: evidence.models,
            ephemeral: route.ephemeral,
          }
        : undefined,
    fetchSignature,
  };
}

export async function verifyCapturedResponse(
  record: CapturedResponse,
  signature?: CompletionSignature,
) {
  const { id, requestBody, binding } = record;
  const responseBody = await record.responseBody;
  if (signature === undefined) {
    signature = await binding.fetchSignature({
      completionId: id,
      signingAlgo: binding.signingAlgo,
    });
  }
  return verifyReceipt(binding, {
    id,
    requestBody,
    responseBody,
    signature,
    context: record.context,
  });
}

type SignedExchange = {
  context?: ModelResponseContext;
  id: string;
  requestBody: Uint8Array;
  responseBody: Uint8Array;
  signature: CompletionSignature;
};

export function verifyReceipt(
  binding: ReceiptBinding,
  { id, requestBody, responseBody, signature, context }: SignedExchange,
): VerifiedCompletionResult {
  const { gateway, model } = binding;
  if (signature.signer.signingAlgo !== binding.signingAlgo) {
    throw new VerificationError({ code: 'signature.signer_mismatch' });
  }
  if (signature.kind === 'gateway') {
    if (context || model?.ephemeral)
      throw kindMismatch('provider_tee', signature.kind);
    verifyGatewayResponse({
      responseId: id,
      requestBody,
      responseBody,
      signature,
      attestation: gateway,
    });
    return {
      id,
      completionId: id,
      signatureKind: 'gateway',
      signature,
      attestation: gateway,
    };
  }
  if (isPqAlgorithm(binding.signingAlgo) && !context)
    throw kindMismatch('gateway', signature.kind);
  if (!model?.reports.length) throw kindMismatch('gateway', signature.kind);
  let selected = model.selected;
  let matches: readonly VerifiedModelAttestation[] | undefined;
  if (!selected) {
    matches = standaloneReports(model, signature);
    selected = matches[0];
  }
  verifyModelResponse({
    ...context,
    requestBody,
    responseBody,
    signature,
    attestation: selected,
  });
  const attestations =
    matches ??
    findModelAttestationsForSignature({
      attestations: model.reports,
      signature,
    });
  return {
    id,
    completionId: id,
    attestation: selected,
    signatureKind: 'provider_tee',
    signature,
    attestations,
  };
}

function standaloneReports(
  { key, reports, ephemeral }: ModelBinding,
  signature: CompletionSignature,
) {
  if (!key)
    return findModelAttestationsForSignature({
      attestations: reports,
      signature,
    });
  const matches = reports.filter(
    (report) =>
      report.report.keyMode === (ephemeral ? 'ephemeral' : undefined) &&
      report.signer.signingAlgo === key.signingAlgo &&
      report.signingPublicKey === key.publicKey &&
      (!isPqModelKey(key) ||
        report.report.encryptionPublicKey === key.encryptionPublicKey),
  );
  if (!matches.length)
    throw new VerificationError({ code: 'signature.signer_mismatch' });
  return matches;
}

function kindMismatch(
  expected: CompletionSignature['kind'],
  actual: CompletionSignature['kind'],
) {
  return new VerificationError({
    code: 'signature.kind_mismatch',
    details: { expected, actual },
  });
}
