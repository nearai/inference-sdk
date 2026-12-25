import { Buffer } from 'buffer';
import * as v from 'valibot';
import { TdxQuoteVerificationResultSchema } from '../schemas/hardware';
import type { VerifiedTdxQuote } from '../types/verification';
import { VerificationError } from '../utils/errors';
import { describeExpected, describeValue } from './issues';

/**
 * Quote-verifier boundary.
 *
 * Both the built-in DCAP adapter and a caller-supplied quote verifier return
 * this external shape. Decode it once before the attestation core consumes
 * measurements.
 */
export function decodeTdxQuoteVerifierOutput(value: unknown): VerifiedTdxQuote {
  const parsed = v.safeParse(TdxQuoteVerificationResultSchema, value);
  if (!parsed.success) {
    const issue = parsed.issues[0];
    throw new VerificationError({
      code: 'quote.invalid_result',
      details: {
        path: issuePath(issue),
        expected: describeExpected(issue.expected),
        actual: describeValue(issue.input),
      },
    });
  }

  const quote = parsed.output;
  for (const field of ['mrConfigId', 'rtMr3'] as const) {
    if (quote[field].byteLength !== 48) {
      throw new VerificationError({
        code: 'quote.invalid_result',
        details: {
          path: `quote.${field}`,
          expected: '48 bytes',
          actual: `${quote[field].byteLength} bytes`,
        },
      });
    }
  }
  const boot = quote.bootMeasurements;
  return {
    ...quote,
    reportData: Buffer.from(quote.reportData),
    mrConfigId: Buffer.from(quote.mrConfigId),
    rtMr3: Buffer.from(quote.rtMr3),
    ...(boot && {
      bootMeasurements: {
        mrTd: Buffer.from(boot.mrTd),
        rtMr0: Buffer.from(boot.rtMr0),
        rtMr1: Buffer.from(boot.rtMr1),
        rtMr2: Buffer.from(boot.rtMr2),
      },
    }),
  };
}

function issuePath(issue: v.BaseIssue<unknown>): string {
  const path = v.getDotPath(issue);
  if (!path) {
    return 'quote';
  }
  return path.startsWith('[') ? `quote${path}` : `quote.${path}`;
}
