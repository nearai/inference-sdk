import type { CpuCollateral } from '../types/verification-materials';
import { decodeIntelCollateral } from './intel-materials';
import { inputError } from './errors';
import { Buffer } from 'buffer';
import dcap, {
  Quote,
  getCollateral,
  type Collateral,
  type VerifiedReport,
  verify,
} from '@phala/dcap-qvl';
import type {
  CreateTdxQuoteVerifierParams,
  TdxQuoteVerifier,
  VerifiedTdxQuote,
} from '../types/verification';
import { decodeTdxQuoteVerifierOutput } from '../boundaries/quote-verifier';
import { hexToBuffer } from './common';
import { INTEL_PCCS_API_URL } from './consts';
import { isVerificationError, VerificationError } from './errors';

/** Read PCS lookup parameters from the embedded PCK chain without verifying the quote. */
export function parseIntelCollateralParams(encoded: string): {
  fmspc: string;
  ca: string;
} {
  const quote = Quote.parse(hexToBuffer(encoded, 'attestation.intelQuote'));
  return {
    fmspc: Buffer.from(dcap.intel.getFmspc(quote)).toString('hex'),
    ca: dcap.intel.getCa(quote),
  };
}

/** Use Intel DCAP verification with collateral fetched from the selected service. */
export function createTdxQuoteVerifier({
  pccsUrl = INTEL_PCCS_API_URL,
}: CreateTdxQuoteVerifierParams = {}): TdxQuoteVerifier {
  return (quote) => verifyDcapQuote(quote, pccsUrl);
}

/**
 * Verify an Intel TDX quote using DCAP and expose only the measurements needed
 * by the provider-agnostic verification core.
 */
export async function verifyDcapQuote(
  quote: string,
  pccsUrl = INTEL_PCCS_API_URL,
): Promise<VerifiedTdxQuote> {
  const { bytes: quoteBytes } = parseQuote(quote);
  let collateral: Collateral;
  try {
    collateral = await getCollateral(pccsUrl, quoteBytes);
  } catch (cause) {
    throw new VerificationError(
      {
        code: 'quote.collateral_unavailable',
        retryable: true,
      },
      { cause },
    );
  }

  return verifyWithCollateral(quoteBytes, collateral);
}

function parseQuote(quote: string) {
  let quoteBytes: Uint8Array;
  try {
    quoteBytes = hexToBuffer(quote);
  } catch (cause) {
    throw new VerificationError(
      {
        code: 'quote.verification_failed',
        details: { reason: 'invalid_encoding' },
      },
      { cause },
    );
  }

  try {
    return { bytes: quoteBytes, parsed: Quote.parse(quoteBytes) };
  } catch (cause) {
    throw new VerificationError(
      {
        code: 'quote.verification_failed',
        details: { reason: 'invalid_quote' },
      },
      { cause },
    );
  }
}

export function localQuoteVerifier(materials: CpuCollateral): TdxQuoteVerifier {
  return async (quote) => {
    if (materials?.kind !== 'intel')
      throw inputError({
        field: 'collateral.cpu',
        reason: 'invalid_materials',
      });
    const { bytes, parsed } = parseQuote(quote);
    let collateral: Collateral;
    try {
      collateral = decodeIntelCollateral(materials.collateral, parsed);
    } catch (cause) {
      throw new VerificationError(
        {
          code: 'input.invalid',
          details: {
            field: 'collateral.cpu.collateral',
            reason: 'invalid_materials',
          },
        },
        { cause },
      );
    }
    return verifyWithCollateral(bytes, collateral);
  };
}

function verifyWithCollateral(
  quoteBytes: Uint8Array,
  collateral: Collateral,
): VerifiedTdxQuote {
  let verifiedReport: VerifiedReport;
  try {
    verifiedReport = verify(
      quoteBytes,
      collateral,
      Math.floor(Date.now() / 1000),
    );
  } catch (cause) {
    throw new VerificationError(
      {
        code: 'quote.verification_failed',
        details: { reason: 'verifier_error' },
      },
      { cause },
    );
  }

  let td10: unknown;
  try {
    td10 = verifiedReport.report.asTd10();
  } catch (cause) {
    throw invalidDcapResult(cause);
  }
  if (!td10) {
    throw new VerificationError({
      code: 'quote.unsupported_report_type',
      details: { expected: 'TD10' },
    });
  }

  let result: unknown;
  try {
    result = {
      tcbStatus: verifiedReport.status,
      advisoryIds: verifiedReport.advisory_ids,
      debugEnabled: getDebugEnabled(
        (td10 as { tdAttributes: unknown }).tdAttributes,
      ),
      reportData: (td10 as { reportData: unknown }).reportData,
      mrConfigId: (td10 as { mrConfigId: unknown }).mrConfigId,
      rtMr3: (td10 as { rtMr3: unknown }).rtMr3,
    };
  } catch (cause) {
    throw invalidDcapResult(cause);
  }
  return decodeTdxQuoteVerifierOutput(result);
}

function getDebugEnabled(value: unknown): boolean {
  const attributes = requireBytes(value, 'tdAttributes');
  if (attributes.length < 1) {
    throw new VerificationError({
      code: 'quote.invalid_result',
      details: {
        path: 'tdAttributes',
        expected: 'at least one byte',
        actual: describeValue(value),
      },
    });
  }
  return (attributes[0] & 0x01) !== 0;
}

function requireBytes(value: unknown, path: string): Buffer {
  if (value instanceof Uint8Array) {
    return Buffer.from(value);
  }
  throw new VerificationError({
    code: 'quote.invalid_result',
    details: { path, expected: 'Uint8Array', actual: describeValue(value) },
  });
}

function invalidDcapResult(cause: unknown): VerificationError {
  if (isVerificationError(cause)) {
    return cause;
  }
  return new VerificationError(
    {
      code: 'quote.invalid_result',
      details: {
        path: 'dcap_result',
        expected: 'verified TDX quote',
        actual: 'unreadable',
      },
    },
    { cause },
  );
}

function describeValue(value: unknown): string {
  if (value === null) {
    return 'null';
  }
  if (Array.isArray(value)) {
    return 'array';
  }
  return typeof value;
}
