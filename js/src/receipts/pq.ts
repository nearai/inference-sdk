import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { isPqAlgorithm } from '../algorithms';
import { E2EE_V4_SUPPORTED_ENDPOINTS } from '../inference/e2ee-v4';
import type { SigningIdentity } from '../types/attestation-common';
import type { CompletionSignature } from '../types/chat';
import type {
  VerifyGatewayResponseParams,
  VerifyModelResponseParams,
} from '../types/verification';
import { VerificationError } from '../utils/errors';

function payloadMismatch() {
  return new VerificationError({
    code: 'signature.payload_mismatch',
    details: { source: 'signed_payload', reason: 'text_mismatch' },
  });
}

function verifyReceipt(
  signer: SigningIdentity,
  publicKey: string | undefined,
  signature: CompletionSignature,
  text: string,
) {
  const { signingAlgo, signingAddress } = signer;
  if (
    !isPqAlgorithm(signingAlgo) ||
    signature.signer.signingAlgo !== signingAlgo ||
    signature.signer.signingAddress !== signingAddress
  )
    throw new VerificationError({ code: 'signature.signer_mismatch' });
  if (signature.signedText !== text) throw payloadMismatch();
  const scheme = signingAlgo === 'ml-dsa-65' ? ml_dsa65 : ml_dsa87;
  try {
    const key = hexToBytes(publicKey ?? '');
    if (
      bytesToHex(sha512(key)) === signingAddress &&
      scheme.verify(hexToBytes(signature.signature), utf8ToBytes(text), key)
    )
      return;
  } catch (cause) {
    throw new VerificationError(
      { code: 'signature.invalid', details: { signingAlgo } },
      { cause },
    );
  }
  throw new VerificationError({
    code: 'signature.invalid',
    details: { signingAlgo },
  });
}

export function verifyGatewayReceipt({
  attestation,
  responseId,
  requestBody,
  responseBody,
  signature,
}: VerifyGatewayResponseParams) {
  if (!responseId?.trim())
    throw new VerificationError({
      code: 'input.invalid',
      details: {
        field: 'responseId',
        reason: 'wrong_length',
        expected: 'a nonempty response ID',
      },
    });
  const { signer, report } = attestation;
  const text = JSON.stringify([
    'nearai-gateway-receipt-v1',
    signer.signingAlgo,
    signer.signingAddress,
    responseId,
    bytesToHex(sha256(requestBody)),
    bytesToHex(sha256(responseBody)),
  ]);
  verifyReceipt(signer, report.signingPublicKey, signature, text);
}

export function verifyModelReceipt({
  endpointPath,
  requestNonce,
  requestBody,
  responseBody,
  signature,
  attestation,
}: VerifyModelResponseParams) {
  const { signer, modelKeyId, signingPublicKey } = attestation;
  if (
    !endpointPath ||
    !E2EE_V4_SUPPORTED_ENDPOINTS.includes(endpointPath) ||
    requestNonce?.length !== 16 ||
    !modelKeyId
  )
    throw payloadMismatch();
  let envelope: Record<string, unknown>;
  try {
    envelope = JSON.parse(
      new TextDecoder('utf-8', { fatal: true }).decode(requestBody),
    );
  } catch {
    throw payloadMismatch();
  }
  if (
    typeof envelope?.encrypted_request !== 'string' ||
    !envelope.encrypted_request ||
    typeof envelope.model !== 'string' ||
    envelope.model !== attestation.report.modelName ||
    (envelope.stream !== undefined && typeof envelope.stream !== 'boolean')
  )
    throw payloadMismatch();
  const text = JSON.stringify([
    'nearai-e2ee-receipt-v1',
    signer.signingAlgo,
    signer.signingAddress,
    modelKeyId.slice(2),
    bytesToHex(requestNonce),
    endpointPath,
    envelope.model,
    envelope.stream ?? false,
    'success',
    bytesToHex(sha512(requestBody)),
    bytesToHex(sha512(responseBody)),
  ]);
  verifyReceipt(signer, signingPublicKey, signature, text);
}
