import {
  Quote,
  getCollateral,
  type Collateral,
  type TDReport10,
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
    Quote.parse(quoteBytes);
  } catch (cause) {
    throw new VerificationError(
      {
        code: 'quote.verification_failed',
        details: { reason: 'invalid_quote' },
      },
      { cause },
    );
  }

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

  let td10: TDReport10 | null;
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
      debugEnabled: getDebugEnabled(td10.tdAttributes),
      reportData: td10.reportData,
      mrConfigId: td10.mrConfigId,
      rtMr3: td10.rtMr3,
      bootMeasurements: {
        mrTd: td10.mrTd,
        rtMr0: td10.rtMr0,
        rtMr1: td10.rtMr1,
        rtMr2: td10.rtMr2,
      },
    };
  } catch (cause) {
    throw invalidDcapResult(cause);
  }
  return decodeTdxQuoteVerifierOutput(result);
}

function getDebugEnabled(attributes: Uint8Array): boolean {
  if (attributes.length < 1) {
    throw new VerificationError({
      code: 'quote.invalid_result',
      details: {
        path: 'tdAttributes',
        expected: 'at least one byte',
        actual: `${attributes.length} bytes`,
      },
    });
  }
  return (attributes[0] & 0x01) !== 0;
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
