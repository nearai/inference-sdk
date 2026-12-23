import { decodeTdxQuoteVerifierOutput } from '../boundaries/quote-verifier';
import type { CpuCollateral } from '../types/collateral';
import { downloadIntelCollateral } from './intel-pcs';
import { decodeIntelCollateral } from './intel-collateral';
import { Buffer } from 'buffer';
import dcap, {
  Quote,
  type Collateral,
  type VerifiedReport,
  verify,
} from '@phala/dcap-qvl';
import type {
  CreateDefaultIntelCpuVerifierParams,
  IntelCpuVerifier,
  VerifiedTdxQuote,
} from '../types/verification';
import { hexToBuffer, sha256, validateVerifierUrl } from '../utils/common';
import { INTEL_PCCS_API_URL } from '../utils/consts';
import {
  inputError,
  isVerificationError,
  wrapVerificationError,
  VerificationError,
} from '../utils/errors';

import { VerifiedCache } from './verified-cache';

type IntelCollateral = Awaited<ReturnType<typeof downloadIntelCollateral>>;

// Quotes without an embedded PCK chain need a quote-specific lookup.
async function cacheKey(quote: Quote, raw: Uint8Array) {
  let chain: Uint8Array | undefined;
  try {
    chain = quote.rawCertChain();
  } catch {
    // Encrypted PPID quotes have no embedded chain.
  }
  const digest = await sha256(chain ?? raw);
  return JSON.stringify([
    quote.header.teeType,
    !!chain,
    digest.toString('hex'),
  ]);
}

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
export function createDefaultIntelCpuVerifier({
  pccsUrl = INTEL_PCCS_API_URL,
}: CreateDefaultIntelCpuVerifierParams = {}): IntelCpuVerifier {
  const cache = new VerifiedCache<IntelCollateral>();
  return async (quote) => {
    const { bytes, download } = await loadIntelCollateral(
      quote,
      pccsUrl,
      cache,
    );
    try {
      const result = verifyWithCollateral(bytes, download.value.decoded);
      cache.remember(download);
      return result;
    } catch (error) {
      if (
        error instanceof VerificationError &&
        error.cause instanceof Error &&
        /expired/i.test(error.cause.message)
      )
        cache.evict(download);
      throw error;
    }
  };
}

async function loadIntelCollateral(
  quote: string,
  pccsUrl: string,
  cache = new VerifiedCache<IntelCollateral>(),
) {
  validateVerifierUrl(pccsUrl, 'pccsUrl');
  const { bytes, parsed } = parseQuote(quote);
  try {
    const key = await cacheKey(parsed, bytes);
    const download = await cache.get(key, () =>
      downloadIntelCollateral(pccsUrl, parsed),
    );
    return { bytes, download };
  } catch (cause) {
    throw new VerificationError(
      { code: 'quote.collateral_unavailable', retryable: true },
      { cause },
    );
  }
}

export async function fetchIntelCollateral(
  quote: string,
  pccsUrl = INTEL_PCCS_API_URL,
): Promise<CpuCollateral> {
  const { download } = await loadIntelCollateral(quote, pccsUrl);
  return { kind: 'intel', collateral: download.value.raw };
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

export function localQuoteVerifier(cpu: CpuCollateral): IntelCpuVerifier {
  return async (quote) => {
    if (cpu?.kind !== 'intel')
      throw inputError({
        field: 'collateral.cpu',
        reason: 'invalid_collateral',
      });
    const { bytes, parsed } = parseQuote(quote);
    let collateral: Collateral;
    try {
      collateral = decodeIntelCollateral(cpu.collateral, parsed);
    } catch (cause) {
      throw new VerificationError(
        {
          code: 'input.invalid',
          details: {
            field: 'collateral.cpu.collateral',
            reason: 'invalid_collateral',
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

  try {
    const td10 = verifiedReport.report.asTd10();
    if (!td10) {
      throw new VerificationError({
        code: 'quote.unsupported_report_type',
        details: { expected: 'TD10' },
      });
    }
    return {
      tcbStatus: verifiedReport.status,
      advisoryIds: verifiedReport.advisory_ids,
      debugEnabled: getDebugEnabled(td10.tdAttributes),
      reportData: bufferView(td10.reportData),
      mrConfigId: bufferView(td10.mrConfigId),
      rtMr3: bufferView(td10.rtMr3),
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
}

// Keep the standalone verifier's Buffer results without copying DCAP's byte arrays.
function bufferView(bytes: Uint8Array): Buffer {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
}

function getDebugEnabled(attributes: Uint8Array): boolean {
  if (!(attributes instanceof Uint8Array) || attributes.length === 0) {
    throw new VerificationError({
      code: 'quote.invalid_result',
      details: {
        path: 'tdAttributes',
        expected: 'at least one byte',
        actual: attributes instanceof Uint8Array ? 'empty' : typeof attributes,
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

export async function verifyIntelQuote(
  intelQuote: string,
  verifier: IntelCpuVerifier,
): Promise<VerifiedTdxQuote> {
  let quote: unknown;
  try {
    quote = await verifier(intelQuote);
  } catch (cause) {
    throw wrapVerificationError(
      {
        code: 'quote.verification_failed',
        details: { reason: 'verifier_error' },
      },
      cause,
    );
  }

  return decodeTdxQuoteVerifierOutput(quote);
}
