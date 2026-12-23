import { verifyGatewayResponse, verifyModelResponse } from './signatures';
import { findModelAttestationsForSignature } from './signers';
import type { Session } from '../session/gateway';
import type { CompletionSignature } from '../types/chat';
import type { VerifiedCompletionResult } from '../types/inference-client';
import type {
  VerifiedGatewayAttestation,
  VerifiedModelAttestation,
} from '../types/verification';
import { VerificationError } from '../utils/errors';

export type SignerPolicy = 'gatewayOnly' | 'gatewayOrModel';

type ReceiptBinding = {
  signingAlgo: Session['signingAlgo'];
  gateway: VerifiedGatewayAttestation;
  model?: {
    selected: VerifiedModelAttestation;
    reports: readonly VerifiedModelAttestation[];
    required: boolean;
  };
  fetchSignature: Session['fetchSignature'];
};

export type CapturedResponse = {
  id: string;
  requestBody: Uint8Array;
  responseBody: Promise<Uint8Array>;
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
            required: route.ephemeral,
          }
        : undefined,
    fetchSignature,
  };
}

export async function verifyCapturedResponse(record: CapturedResponse) {
  const { id, requestBody, binding } = record;
  const responseBody = await record.responseBody;
  const signature = await binding.fetchSignature({
    completionId: id,
    signingAlgo: binding.signingAlgo,
  });
  return verifyReceipt(binding, { id, requestBody, responseBody, signature });
}

export function verifyReceipt(
  binding: ReceiptBinding,
  {
    id,
    requestBody,
    responseBody,
    signature,
  }: {
    id: string;
    requestBody: Uint8Array;
    responseBody: Uint8Array;
    signature: CompletionSignature;
  },
): VerifiedCompletionResult {
  const { gateway, model } = binding;
  if (signature.signer.signingAlgo !== binding.signingAlgo) {
    throw new VerificationError({ code: 'signature.signer_mismatch' });
  }
  if (signature.kind === 'gateway') {
    if (model?.required) throw kindMismatch('provider_tee', signature.kind);
    verifyGatewayResponse({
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
  if (!model) throw kindMismatch('gateway', signature.kind);
  verifyModelResponse({
    requestBody,
    responseBody,
    signature,
    attestation: model.selected,
  });
  const attestations = findModelAttestationsForSignature({
    attestations: model.reports,
    signature,
  });
  return {
    id,
    completionId: id,
    attestation: model.selected,
    signatureKind: 'provider_tee',
    signature,
    attestations,
  };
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
