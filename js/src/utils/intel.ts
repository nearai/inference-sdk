import { Buffer } from 'buffer';
import {
  Quote,
  getCollateral,
  type Collateral,
  type VerifiedReport,
  verify,
} from '@phala/dcap-qvl';
import { VERIFICATION_TIMEOUT_MS } from '../core/retry';
import type {
  CreateTdxQuoteVerifierParams,
  TdxQuoteVerifier,
  VerifiedTdxQuote,
} from '../types/verification';
import { decodeTdxQuoteVerifierOutput } from '../boundaries/quote-verifier';
import { hexToBuffer, sha256 } from './common';
import { INTEL_PCCS_API_URL } from './consts';
import { isVerificationError, VerificationError } from './errors';
import { type Download, VerifiedCache } from './verified-cache';

const collateralCache = new VerifiedCache<Collateral>();

// DCAP returns the PCK chain with the collateral. Quotes without an embedded
// chain need a quote-specific lookup.
async function cacheKey(url: string, quote: Quote, raw: Uint8Array) {
  let chain: Uint8Array | undefined;
  try {
    chain = quote.rawCertChain();
  } catch {
    // Encrypted PPID quotes have no embedded chain.
  }
  const digest = await sha256(chain ?? raw);
  return JSON.stringify([
    url,
    quote.header.teeType,
    !!chain,
    digest.toString('hex'),
  ]);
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

  let parsed: Quote;
  try {
    parsed = Quote.parse(quoteBytes);
  } catch (cause) {
    throw new VerificationError(
      {
        code: 'quote.verification_failed',
        details: { reason: 'invalid_quote' },
      },
      { cause },
    );
  }

  let collateral: Download<Collateral>;
  try {
    const key = await cacheKey(pccsUrl, parsed, quoteBytes);
    collateral = await collateralCache.get(key, () =>
      getCollateral(pccsUrl, quoteBytes, {
        timeoutMs: VERIFICATION_TIMEOUT_MS,
      }),
    );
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
      collateral.value,
      Math.floor(Date.now() / 1000),
    );
  } catch (cause) {
    if (cause instanceof Error && /expired/i.test(cause.message))
      collateralCache.evict(collateral);
    throw new VerificationError(
      {
        code: 'quote.verification_failed',
        details: { reason: 'verifier_error' },
      },
      { cause },
    );
  }

  collateralCache.remember(collateral);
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
