import { isPqModelKey, type ModelKey } from '../encryption/model-key';
import type { SigningAlgo } from '../types/attestation-common';
import type { CompletionSignature } from '../types/chat';
import type { CompletionSignatureQuery } from '../types/cloud-api';
import type { VerifiedCompletionResult } from '../types/response';
import type {
  ModelResponseContext,
  VerifiedGatewayAttestation,
  VerifiedModelAttestation,
} from '../types/verification';
import { isPqAlgorithm } from '../utils/algorithms';
import { VerificationError } from '../utils/errors';
import { verifyGatewayResponse, verifyModelResponse } from './signatures';
import { findModelAttestationsForSignature } from './signers';

export type SignerPolicy = 'gatewayOnly' | 'gatewayOrModel' | 'modelOnly';

export type ReceiptBinding = {
  signingAlgo: SigningAlgo;
  signerPolicy: SignerPolicy;
  gateway: VerifiedGatewayAttestation;
  reports: readonly VerifiedModelAttestation[];
  selected?: VerifiedModelAttestation;
  modelKey?: ModelKey;
};

export type WireExchange = {
  id: string;
  requestBody: Uint8Array;
  responseBody: Promise<Uint8Array>;
  context?: ModelResponseContext;
};

export type CapturedResponse = WireExchange & {
  binding: ReceiptBinding;
  fetchSignature: (
    query: CompletionSignatureQuery,
  ) => Promise<CompletionSignature>;
};

type SignedExchange = {
  id: string;
  requestBody: Uint8Array;
  responseBody: Uint8Array;
  signature: CompletionSignature;
  context?: ModelResponseContext;
};

export async function verifyCapturedResponse(
  record: CapturedResponse,
  provided?: CompletionSignature,
) {
  const { id, requestBody, context, binding } = record;
  const responseBody = await record.responseBody;
  const signature =
    provided !== undefined
      ? provided
      : await record.fetchSignature({
          completionId: id,
          signingAlgo: binding.signingAlgo,
        });
  return verifyReceipt(binding, {
    id,
    requestBody,
    responseBody,
    context,
    signature,
  });
}

export function verifyReceipt(
  binding: ReceiptBinding,
  exchange: SignedExchange,
): VerifiedCompletionResult {
  const { signature, context } = exchange;
  if (signature.signer.signingAlgo !== binding.signingAlgo)
    throw new VerificationError({ code: 'signature.signer_mismatch' });
  if (signature.kind === 'gateway') {
    if (binding.signerPolicy === 'modelOnly' || context)
      throw kindMismatch('provider_tee', signature.kind);
    return verifyGateway(binding.gateway, exchange);
  }
  if (binding.signerPolicy === 'gatewayOnly' || !binding.reports.length)
    throw kindMismatch('gateway', signature.kind);
  if (isPqAlgorithm(binding.signingAlgo) && !context)
    throw kindMismatch('gateway', signature.kind);
  return verifyModel(binding, exchange);
}

function verifyGateway(
  attestation: VerifiedGatewayAttestation,
  { id, requestBody, responseBody, signature }: SignedExchange,
): VerifiedCompletionResult {
  verifyGatewayResponse({
    responseId: id,
    requestBody,
    responseBody,
    signature,
    attestation,
  });
  return {
    id,
    completionId: id,
    signatureKind: 'gateway',
    signature,
    attestation,
  };
}

function verifyModel(
  binding: ReceiptBinding,
  { id, requestBody, responseBody, context, signature }: SignedExchange,
): VerifiedCompletionResult {
  const { selected, reports } = binding;
  // The client knows the selected replica. Standalone calls bind it by the key used for the request.
  const matches = selected ? undefined : matchReports(binding, signature);
  const attestation = selected ?? matches?.[0];
  if (!attestation)
    throw new VerificationError({ code: 'signature.signer_mismatch' });
  verifyModelResponse({
    ...context,
    requestBody,
    responseBody,
    signature,
    attestation,
  });
  const attestations =
    matches ??
    findModelAttestationsForSignature({ attestations: reports, signature });
  return {
    id,
    completionId: id,
    signatureKind: 'provider_tee',
    signature,
    attestation,
    attestations,
  };
}

function matchReports(
  { reports, modelKey, signerPolicy }: ReceiptBinding,
  signature: CompletionSignature,
) {
  if (!modelKey)
    return findModelAttestationsForSignature({
      attestations: reports,
      signature,
    });
  const keyMode = signerPolicy === 'modelOnly' ? 'ephemeral' : undefined;
  return reports.filter(({ report, signer, signingPublicKey }) => {
    if (
      report.keyMode !== keyMode ||
      signer.signingAlgo !== modelKey.signingAlgo
    )
      return false;
    if (signingPublicKey !== modelKey.publicKey) return false;
    return (
      !isPqModelKey(modelKey) ||
      report.encryptionPublicKey === modelKey.encryptionPublicKey
    );
  });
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
