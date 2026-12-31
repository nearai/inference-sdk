import { sha256 } from '@noble/hashes/sha256';
import { sha512 } from '@noble/hashes/sha512';
import {
  bytesToHex,
  concatBytes,
  hexToBytes,
  utf8ToBytes,
} from '@noble/hashes/utils';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import type { GatewayAttestation } from '../types/attestation-gateway';
import type {
  GatewayClientBinding,
  GatewayTlsBinding,
  VerifyGatewayResponseParams,
} from '../types/verification';
import { VerificationError } from '../utils/errors';

function invalid(): never {
  throw new VerificationError({
    code: 'binding.report_data_mismatch',
    details: { source: 'signerBinding' },
  });
}

function gatewayKey(report: GatewayAttestation) {
  const { signingAlgo, signingAddress } = report.signer;
  if (
    !report.signingPublicKey ||
    (signingAlgo !== 'ml-dsa-65' && signingAlgo !== 'ml-dsa-87')
  )
    return invalid();
  if (
    !/^[0-9a-fA-F]+$/.test(report.signingPublicKey) ||
    report.signingPublicKey.length % 2 !== 0
  )
    return invalid();
  const key = hexToBytes(report.signingPublicKey);
  if (
    key.length !== (signingAlgo === 'ml-dsa-65' ? 1952 : 2592) ||
    bytesToHex(sha512(key)) !== signingAddress
  )
    return invalid();
  return key;
}

export function verifyGatewayBinding(
  report: GatewayAttestation,
  client: GatewayClientBinding,
  data: Uint8Array,
): GatewayTlsBinding {
  const key = gatewayKey(report);
  const nonce = hexToBytes(client.nonce);
  const tls =
    client.spkiFingerprint === undefined
      ? undefined
      : hexToBytes(client.spkiFingerprint);
  if (
    nonce.length !== 32 ||
    (tls && tls.length !== 32) ||
    report.spkiFingerprint !== client.spkiFingerprint
  )
    return invalid();
  const binding = concatBytes(
    utf8ToBytes('nearai-gateway-key-v1\0'),
    utf8ToBytes(report.signer.signingAlgo),
    Uint8Array.of(0),
    key,
    tls ? concatBytes(Uint8Array.of(1), tls) : Uint8Array.of(0),
    nonce,
  );
  if (bytesToHex(sha512(binding)) !== bytesToHex(data)) return invalid();
  return tls
    ? { kind: 'attested', spkiFingerprint: bytesToHex(tls) }
    : { kind: 'none' };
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
  const key = gatewayKey(attestation.report);
  const { signingAlgo, signingAddress } = attestation.report.signer;
  if (
    signingAlgo !== signature.signer.signingAlgo ||
    signingAddress !== signature.signer.signingAddress
  )
    throw new VerificationError({ code: 'signature.signer_mismatch' });
  const text = JSON.stringify([
    'nearai-gateway-receipt-v1',
    signingAlgo,
    signingAddress,
    responseId,
    bytesToHex(sha256(requestBody)),
    bytesToHex(sha256(responseBody)),
  ]);
  if (signature.signedText !== text)
    throw new VerificationError({
      code: 'signature.payload_mismatch',
      details: { source: 'signed_payload', reason: 'text_mismatch' },
    });
  const scheme = signingAlgo === 'ml-dsa-65' ? ml_dsa65 : ml_dsa87;
  if (
    !/^[0-9a-fA-F]+$/.test(signature.signature) ||
    signature.signature.length !==
      (signingAlgo === 'ml-dsa-65' ? 3309 : 4627) * 2 ||
    !scheme.verify(hexToBytes(signature.signature), utf8ToBytes(text), key)
  )
    throw new VerificationError({
      code: 'signature.invalid',
      details: { signingAlgo },
    });
}
