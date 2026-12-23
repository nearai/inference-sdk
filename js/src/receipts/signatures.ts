import { Buffer } from 'buffer';
import { ethers } from 'ethers';
import nacl from 'tweetnacl';
import * as v from 'valibot';
import { CompletionRequestModelSchema } from '../schemas';
import type { SigningAlgo, SigningIdentity } from '../types/attestation-common';
import type { CompletionSignature } from '../types/chat';
import type {
  VerifyGatewayResponseParams,
  VerifyModelResponseParams,
} from '../types/verification';
import { hexToBuffer, parseJsonBytes } from '../utils/common';
import { type SdkErrorOptions, VerificationError } from '../utils/errors';

/**
 * Verify a model-serving signature over the exact completion bytes against the
 * signer in a caller-supplied model-attestation result.
 */
export function verifyModelResponse({
  requestBody,
  responseBody,
  signature,
  attestation,
}: VerifyModelResponseParams): void {
  assertSignatureKind(signature, 'provider_tee');
  const model = getCanonicalModelIdFromRequest(requestBody);
  const expectedText = `${model}:${bodyHashes(requestBody, responseBody)}`;
  verifySignature(signature, expectedText, attestation);
}

/**
 * Verify the exact request and response bytes against the attested Gateway signer.
 */
export function verifyGatewayResponse({
  requestBody,
  responseBody,
  signature,
  attestation,
}: VerifyGatewayResponseParams): void {
  assertSignatureKind(signature, 'gateway');
  verifySignature(
    signature,
    bodyHashes(requestBody, responseBody),
    attestation,
  );
}

type SignatureField = 'signature' | 'signer.signingAddress';

function bodyHashes(requestBody: Uint8Array, responseBody: Uint8Array): string {
  return `${hashBytes(requestBody)}:${hashBytes(responseBody)}`;
}

function assertSignatureKind(
  signature: CompletionSignature,
  expected: CompletionSignature['kind'],
): void {
  if (signature.kind !== expected) {
    throw new VerificationError({
      code: 'signature.kind_mismatch',
      details: { expected, actual: signature.kind },
    });
  }
}

function verifySignature(
  signature: CompletionSignature,
  expectedText: string,
  attestation: { signer: SigningIdentity },
): void {
  if (signature.signedText !== expectedText) {
    throw new VerificationError({
      code: 'signature.payload_mismatch',
      details: { source: 'signed_payload', reason: 'text_mismatch' },
    });
  }
  const address =
    signature.signer.signingAlgo === 'ecdsa'
      ? verifyEcdsaSignature(signature)
      : verifyEd25519Signature(signature);
  const { signer } = attestation;
  if (
    signature.signer.signingAlgo !== signer.signingAlgo ||
    !address.equals(hexToBuffer(signer.signingAddress))
  ) {
    throw new VerificationError({ code: 'signature.signer_mismatch' });
  }
}

function verifyEcdsaSignature(signature: CompletionSignature): Buffer {
  const signed = parseSignatureHex(signature.signature, 'signature');
  const address = parseSignatureHex(
    signature.signer.signingAddress,
    'signer.signingAddress',
  );
  assertLength('signature', signed, 65);
  assertLength('signer.signingAddress', address, 20);

  let recovered: string;
  try {
    recovered = ethers.verifyMessage(
      signature.signedText,
      ethers.hexlify(signed),
    );
  } catch (cause) {
    throw invalidSignature('ecdsa', { cause });
  }
  if (!parseSignatureHex(recovered, 'signer.signingAddress').equals(address))
    throw invalidSignature('ecdsa');
  return address;
}

function verifyEd25519Signature(signature: CompletionSignature): Buffer {
  const publicKey = parseSignatureHex(
    signature.signer.signingAddress,
    'signer.signingAddress',
  );
  const signed = parseSignatureHex(signature.signature, 'signature');
  assertLength('signer.signingAddress', publicKey, 32);
  assertLength('signature', signed, 64);

  let valid: boolean;
  try {
    valid = nacl.sign.detached.verify(
      Buffer.from(signature.signedText, 'utf8'),
      signed,
      publicKey,
    );
  } catch (cause) {
    throw invalidSignature('ed25519', { cause });
  }
  if (!valid) throw invalidSignature('ed25519');
  return publicKey;
}

function hashBytes(value: Uint8Array): string {
  return ethers.sha256(value).slice(2);
}

/**
 * Model signatures identify the canonical model. To avoid silently treating
 * an alias as that identity, the verifier requires the exact raw completion
 * request to name that model. Use x-no-aliasing on the request.
 */
function getCanonicalModelIdFromRequest(requestBody: Uint8Array): string {
  let request: unknown;
  try {
    request = parseJsonBytes(requestBody);
  } catch {
    throw new VerificationError({
      code: 'signature.payload_mismatch',
      details: { source: 'request_model', reason: 'invalid_json' },
    });
  }
  const parsed = v.safeParse(CompletionRequestModelSchema, request);
  if (!parsed.success) {
    throw new VerificationError({
      code: 'signature.payload_mismatch',
      details: { source: 'request_model', reason: 'missing_model' },
    });
  }
  return parsed.output.model;
}

function parseSignatureHex(value: string, field: SignatureField): Buffer {
  try {
    return hexToBuffer(value);
  } catch (cause) {
    throw new VerificationError(
      {
        code: 'signature.format_invalid',
        details: { field, reason: 'invalid_hex' },
      },
      { cause },
    );
  }
}

function assertLength(
  field: SignatureField,
  bytes: Uint8Array,
  expectedBytes: number,
): void {
  const actualBytes = bytes.length;
  if (actualBytes === expectedBytes) return;
  throw new VerificationError({
    code: 'signature.format_invalid',
    details: { field, reason: 'wrong_length', expectedBytes, actualBytes },
  });
}

function invalidSignature(
  signingAlgo: SigningAlgo,
  options?: SdkErrorOptions,
): VerificationError {
  return new VerificationError(
    { code: 'signature.invalid', details: { signingAlgo } },
    options,
  );
}
