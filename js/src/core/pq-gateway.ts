import { sha256 } from '@noble/hashes/sha256';
import { sha512 } from '@noble/hashes/sha512';
import {
  bytesToHex,
  concatBytes,
  hexToBytes,
  utf8ToBytes,
} from '@noble/hashes/utils';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import * as v from 'valibot';
import { PQReportSchema } from '../schemas';
import type {
  AttestationPolicy,
  AttestationVerifiers,
} from '../types/verification';
import { VerificationError } from '../utils/errors';
import { verifyAdvertisedReportData } from './attestation-common';
import { runDeploymentVerifier } from './deployment-verifier';
import { verifyDstackDeployment, verifyTdxQuote } from './dstack-attestation';
import type { PQModelBinding } from './pq-v4';

export type PQGatewayBinding = Pick<
  PQModelBinding,
  'algorithm' | 'tls' | 'nonce' | 'reportData'
> & {
  report: Record<string, unknown>;
};

export type PQGatewayKey = {
  verifyReceipt(
    id: string,
    request: Uint8Array,
    response: Uint8Array,
    receipt: Record<string, unknown>,
  ): void;
};

function invalid(): never {
  throw new VerificationError({
    code: 'e2ee.decryption_failed',
    details: { field: 'pq_gateway' },
  });
}

/** Pass authenticated quote data and the caller's nonce and optional SPKI digest. */
export function verifyPQGatewayBinding(input: PQGatewayBinding): PQGatewayKey {
  const { algorithm, report, nonce, reportData, tls } = input;
  if (
    (algorithm !== 'ml-dsa-65' && algorithm !== 'ml-dsa-87') ||
    nonce.length !== 32 ||
    (tls !== undefined && tls.length !== 32) ||
    report.signing_algo !== algorithm ||
    report.request_nonce !== bytesToHex(nonce) ||
    (report.tls_cert_fingerprint ?? null) !== (tls ? bytesToHex(tls) : null) ||
    typeof report.signing_public_key !== 'string'
  )
    return invalid();

  const publicKey = hexToBytes(report.signing_public_key);
  const address = bytesToHex(sha512(publicKey));
  const data = concatBytes(
    utf8ToBytes('nearai-gateway-key-v1\0'),
    utf8ToBytes(algorithm),
    Uint8Array.of(0),
    publicKey,
    tls ? concatBytes(Uint8Array.of(1), tls) : Uint8Array.of(0),
    nonce,
  );
  if (
    publicKey.length !== (algorithm === 'ml-dsa-65' ? 1952 : 2592) ||
    report.signing_address !== address ||
    bytesToHex(sha512(data)) !== bytesToHex(reportData)
  )
    return invalid();

  const signer = algorithm === 'ml-dsa-65' ? ml_dsa65 : ml_dsa87;
  return {
    verifyReceipt(id, request, response, receipt) {
      const text = JSON.stringify([
        'nearai-gateway-receipt-v1',
        algorithm,
        address,
        id,
        bytesToHex(sha256(request)),
        bytesToHex(sha256(response)),
      ]);
      if (
        receipt.signature_kind !== 'gateway' ||
        receipt.signing_algo !== algorithm ||
        receipt.signing_address !== address ||
        receipt.text !== text ||
        typeof receipt.signature !== 'string' ||
        !signer.verify(
          hexToBytes(receipt.signature),
          utf8ToBytes(text),
          publicKey,
        )
      )
        invalid();
    },
  };
}

/** Verify the full Gateway quote and deployment policy before using its receipt key. */
export async function verifyPQGatewayAttestation(
  input: Omit<PQGatewayBinding, 'reportData'> & {
    policy?: AttestationPolicy;
    verifiers?: AttestationVerifiers;
  },
): Promise<PQGatewayKey> {
  const raw = v.parse(PQReportSchema, input.report);
  if (!raw.report_data) return invalid();
  const quote = await verifyTdxQuote({
    intelQuote: raw.intel_quote,
    policy: input.policy,
    verifier: input.verifiers?.tdxQuote,
  });
  verifyAdvertisedReportData(raw.report_data, quote.reportData);
  const key = verifyPQGatewayBinding({
    ...input,
    reportData: quote.reportData,
  });
  const deployment = await verifyDstackDeployment({
    attestation: {
      appCompose: raw.info.tcb_info.app_compose,
      eventLog: raw.event_log,
    },
    quote,
  });
  await runDeploymentVerifier(deployment, input.verifiers?.deployment);
  return key;
}
