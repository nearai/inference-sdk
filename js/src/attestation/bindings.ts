import { Buffer } from 'buffer';
import { decodeNvidiaPayloadNonce } from '../boundaries/nvidia';
import type {
  AttestationEvidence,
  SigningIdentity,
} from '../types/attestation-common';
import { signingAddressBytes } from '../utils/algorithms';
import {
  hexToBuffer,
  requireByteLength,
  sha256,
  trimHexPrefix,
  utf8,
} from '../utils/common';
import { VerificationError } from '../utils/errors';

type NonceSource =
  | 'attestationNonce'
  | 'quoteReportData'
  | 'nvidiaPayload'
  | 'composeManagerAttestation';

type VerifyReportedNonceParams = {
  reportedNonce: string;
  nonce: string;
  source?: NonceSource;
};

type VerifyReportDataBindingWithTlsFingerprintParams = {
  reportData: Uint8Array;
  nonce: string;
  signingAddress: string;
  reportedSpkiFingerprint: string;
};

type VerifyReportDataBindingParams = {
  reportData: Uint8Array;
  nonce: string;
  signingAddress: string;
};

/**
 * Reject an inconsistent wire report early. This JSON field is untrusted;
 * freshness is established only when the Intel-signed report data contains the
 * same caller nonce.
 */
export function verifyReportedNonce({
  reportedNonce,
  nonce,
  source = 'attestationNonce',
}: VerifyReportedNonceParams): void {
  const expected = requireByteLength({
    value: nonce,
    byteLength: 32,
    label: 'nonce',
  });
  const reported = requireByteLength({
    value: reportedNonce,
    byteLength: 32,
    label:
      source === 'nvidiaPayload'
        ? 'nvidiaPayload.nonce'
        : source === 'composeManagerAttestation'
          ? 'composeManagerAttestation.nonce'
          : 'attestation.nonce',
  });

  if (!reported.equals(expected)) {
    throw new VerificationError({
      code: 'binding.nonce_mismatch',
      details: { source },
    });
  }
}

/**
 * Verify the signer-and-TLS report-data layout held inside an Intel-signed
 * quote:
 *
 * - bytes [0, 32): SHA-256(signing-address bytes || TLS SPKI fingerprint)
 * - bytes [32, 64): caller's 32-byte nonce
 *
 * The returned fingerprint is authenticated by the quote. Comparing it with a
 * live TLS peer is a separate check: a report can contain evidence for several
 * instances, but the client observes only the endpoint serving this request.
 */
export async function verifyReportDataBindingWithTlsFingerprint(
  input: VerifyReportDataBindingWithTlsFingerprintParams,
): Promise<string> {
  const reportData = verifyQuoteReportDataNonce({
    reportData: input.reportData,
    nonce: input.nonce,
  });
  const reportedSpkiFingerprint = requireByteLength({
    value: input.reportedSpkiFingerprint,
    byteLength: 32,
    label: 'attestation.spkiFingerprint',
  });

  const signingAddress = hexToBuffer(
    input.signingAddress,
    'signer.signingAddress',
  );
  const expectedBinding = await sha256(
    Buffer.concat([signingAddress, reportedSpkiFingerprint]),
  );
  if (!reportData.subarray(0, 32).equals(expectedBinding)) {
    throw new VerificationError({
      code: 'binding.report_data_mismatch',
      details: { source: 'signerTlsBinding' },
    });
  }

  return reportedSpkiFingerprint.toString('hex');
}

/** Bind an already quote-authenticated SPKI fingerprint to the observed peer. */
export function verifyPeerSpkiFingerprint(
  attestedSpkiFingerprint: string,
  observedSpkiFingerprint: string,
): void {
  const reportedSpkiFingerprint = requireByteLength({
    value: attestedSpkiFingerprint,
    byteLength: 32,
    label: 'attestation.spkiFingerprint',
  });
  const peerSpkiFingerprint = requireByteLength({
    value: observedSpkiFingerprint,
    byteLength: 32,
    label: 'clientBinding.spkiFingerprint',
  });
  if (!reportedSpkiFingerprint.equals(peerSpkiFingerprint)) {
    throw new VerificationError({
      code: 'binding.spki_fingerprint_mismatch',
    });
  }
}

/**
 * Verify the signer-and-nonce report-data layout used when TLS binding is not
 * requested. The first half is the signing address zero-padded to 32 bytes;
 * the second half is the caller nonce.
 */
export function verifyReportDataBinding({
  reportData: rawReportData,
  nonce,
  signingAddress: rawSigningAddress,
}: VerifyReportDataBindingParams): void {
  const reportData = verifyQuoteReportDataNonce({
    reportData: rawReportData,
    nonce,
  });
  const signingAddress = hexToBuffer(
    rawSigningAddress,
    'signer.signingAddress',
  );
  const expectedBinding = Buffer.alloc(32);
  signingAddress.copy(expectedBinding);
  if (!reportData.subarray(0, 32).equals(expectedBinding)) {
    throw new VerificationError({
      code: 'binding.report_data_mismatch',
      details: { source: 'signerBinding' },
    });
  }
}

export function requireReportDataLength(reportData: Uint8Array) {
  if (reportData.length !== 64) {
    throw new VerificationError({
      code: 'binding.report_data_invalid',
      details: {
        source: 'quoteReportData',
        reason: 'wrong_length',
        expectedBytes: 64,
        actualBytes: reportData.length,
      },
    });
  }
}

type VerifyQuoteReportDataNonceParams = {
  reportData: Uint8Array;
  nonce: string;
};

export function verifyQuoteReportDataNonce({
  reportData: rawReportData,
  nonce,
}: VerifyQuoteReportDataNonceParams): Buffer {
  const reportData = Buffer.from(rawReportData);
  const expectedNonce = requireByteLength({
    value: nonce,
    byteLength: 32,
    label: 'nonce',
  });
  if (!reportData.subarray(32, 64).equals(expectedNonce)) {
    throw new VerificationError({
      code: 'binding.nonce_mismatch',
      details: { source: 'quoteReportData' },
    });
  }
  return reportData;
}

/**
 * dstack prefixes SHA-256(raw app_compose UTF-8) with version byte 0x01 in
 * MRCONFIGID. The rest of MRCONFIGID is reserved and is not re-serialized.
 */
export async function verifyAppComposeMrConfigBinding(
  appCompose: string,
  mrConfigId: Uint8Array,
  measuredComposeHash: string | undefined,
): Promise<void> {
  const mrConfig = Buffer.from(mrConfigId);
  if (mrConfig.length < 33) {
    throw new VerificationError({
      code: 'measurement.mrconfigid_invalid',
      details: {
        reason: 'wrong_length',
        minimumBytes: 33,
        actualBytes: mrConfig.length,
      },
    });
  }
  if (mrConfig[0] !== 0x01) {
    throw new VerificationError({
      code: 'measurement.mrconfigid_invalid',
      details: { reason: 'unsupported_version', version: mrConfig[0] },
    });
  }

  const composeHash = await sha256(utf8(appCompose));
  if (
    !mrConfig.subarray(1, 33).equals(composeHash) ||
    (measuredComposeHash !== undefined &&
      trimHexPrefix(measuredComposeHash).toLowerCase() !==
        composeHash.toString('hex'))
  ) {
    throw new VerificationError({
      code: 'measurement.app_compose_mrconfigid_mismatch',
    });
  }
}

/** Compare the API's optional `report_data` with the bytes verified by TDX or SEV-SNP. */
export function verifyReportDataClaim(
  claimedReportData: string | undefined,
  authenticatedReportData: Uint8Array,
): void {
  if (claimedReportData === undefined) {
    return;
  }
  let reported: Buffer;
  try {
    reported = hexToBuffer(claimedReportData, 'attestation.reportedQuoteData');
  } catch (cause) {
    throw new VerificationError(
      {
        code: 'binding.report_data_invalid',
        details: {
          source: 'reportedQuoteData',
          reason: 'invalid_hex',
          expectedBytes: 64,
        },
      },
      { cause },
    );
  }
  if (reported.length !== 64) {
    throw new VerificationError({
      code: 'binding.report_data_invalid',
      details: {
        source: 'reportedQuoteData',
        reason: 'wrong_length',
        expectedBytes: 64,
        actualBytes: reported.length,
      },
    });
  }
  if (!reported.equals(Buffer.from(authenticatedReportData))) {
    throw new VerificationError({
      code: 'binding.report_data_mismatch',
      details: { source: 'reportedQuoteData' },
    });
  }
}

export function verifyGpuNonce(payload: string, nonce: string) {
  verifyReportedNonce({
    reportedNonce: decodeNvidiaPayloadNonce(payload),
    nonce,
    source: 'nvidiaPayload',
  });
}

export function verifySigner(
  { nonce: reportedNonce, signer }: AttestationEvidence,
  nonce: string,
): SigningIdentity {
  verifyReportedNonce({ reportedNonce, nonce });
  const { signingAlgo, signingAddress } = signer;
  requireByteLength({
    value: signingAddress,
    byteLength: signingAddressBytes[signingAlgo],
    label: 'attestation.signer.signingAddress',
  });
  return {
    signingAlgo,
    signingAddress,
  };
}
