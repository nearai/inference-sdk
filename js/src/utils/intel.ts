import type { CpuCollateral } from '../types/collateral';
import { decodeIntelCollateral } from './intel-collateral';
import { Buffer } from 'buffer';
import dcap, {
  Quote,
  getCollateral,
  type Collateral,
  type VerifiedReport,
  verify,
} from '@phala/dcap-qvl';
import type {
  AttestationVerifiers,
  CreateDefaultIntelCpuVerifierParams,
  IntelCpuVerifier,
  VerifiedTdxQuote,
} from '../types/verification';
import { hexToBuffer, sha256, validateVerifierUrl } from './common';
import { INTEL_PCCS_API_URL } from './consts';
import { inputError, isVerificationError, VerificationError } from './errors';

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
  return (quote) => verifyDcapQuote(quote, pccsUrl);
}

/** @deprecated Use createDefaultIntelCpuVerifier. */
export const createTdxQuoteVerifier = createDefaultIntelCpuVerifier;

export function getIntelCpuVerifier(verifiers?: AttestationVerifiers) {
  const cpu = verifiers?.cpu;
  return cpu?.intel?.bind(cpu) ?? verifiers?.tdxQuote?.bind(verifiers);
}

/**
 * Verify an Intel TDX quote using DCAP and expose only the measurements needed
 * by the provider-agnostic verification core.
 */
async function verifyDcapQuote(
  quote: string,
  pccsUrl: string,
): Promise<VerifiedTdxQuote> {
  validateVerifierUrl(pccsUrl, 'pccsUrl');
  const { bytes: quoteBytes, parsed } = parseQuote(quote);
  let collateral: Download<Collateral>;
  try {
    const key = await cacheKey(pccsUrl, parsed, quoteBytes);
    collateral = await collateralCache.get(key, () =>
      getCollateral(pccsUrl, quoteBytes),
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

  return verifyWithCollateral(quoteBytes, collateral.value, collateral);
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
  download?: Download<Collateral>,
): VerifiedTdxQuote {
  let verifiedReport: VerifiedReport;
  try {
    verifiedReport = verify(
      quoteBytes,
      collateral,
      Math.floor(Date.now() / 1000),
    );
  } catch (cause) {
    if (download && cause instanceof Error && /expired/i.test(cause.message))
      collateralCache.evict(download);
    throw new VerificationError(
      {
        code: 'quote.verification_failed',
        details: { reason: 'verifier_error' },
      },
      { cause },
    );
  }

  if (download) collateralCache.remember(download);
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
