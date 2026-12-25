import { sha512 } from '@noble/hashes/sha2.js';
import {
  bytesToHex,
  concatBytes,
  hexToBytes,
  utf8ToBytes,
} from '@noble/hashes/utils.js';
import type { GatewayAttestation } from '../types/attestation-gateway';
import type {
  GatewayClientBinding,
  GatewayTlsBinding,
} from '../types/verification';
import { isPqAlgorithm, pqKeys } from '../utils/algorithms';
import { VerificationError } from '../utils/errors';

function invalid(): never {
  throw new VerificationError({
    code: 'binding.report_data_mismatch',
    details: { source: 'signerBinding' },
  });
}

function gatewayKey(report: GatewayAttestation) {
  const { signingAlgo, signingAddress } = report.signer;
  if (!report.signingPublicKey || !isPqAlgorithm(signingAlgo)) return invalid();
  if (
    !/^[0-9a-fA-F]+$/.test(report.signingPublicKey) ||
    report.signingPublicKey.length % 2 !== 0
  )
    return invalid();
  const key = hexToBytes(report.signingPublicKey);
  if (
    key.length !== pqKeys[signingAlgo].publicKeyBytes ||
    bytesToHex(sha512(key)) !== signingAddress
  )
    return invalid();
  return key;
}

export function verifyPqGatewayBinding(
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
