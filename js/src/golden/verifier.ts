import type { VerifyOptions } from '../types/deployment';
import type { Awaitable } from '../types/shared';
import { VerificationError } from '../utils/errors';
import type { GoldenMeasurementsCatalog } from './catalog';
import type { GoldenMeasurementsResult } from './match';
import { fail, type GoldenEvidence, requireEvidence } from './policy';
import {
  type CreateDefaultGoldenMeasurementsVerifierParams,
  createCatalogSource,
} from './source';

type GoldenVerificationInput = GoldenEvidence &
  VerifyOptions & {
    /** Rechecking fresh attestations after a mismatch. Do not refresh the catalog twice. */
    isRetry?: boolean;
  };

export type GoldenMeasurementsVerifier = (
  input: GoldenVerificationInput,
) => Awaitable<GoldenMeasurementsResult>;

export type VerifyGoldenMeasurementsParams = GoldenEvidence &
  VerifyOptions & {
    catalog?: GoldenMeasurementsCatalog;
    verifier?: GoldenMeasurementsVerifier;
  };

type RefreshInput = 'catalog' | 'attestations';

const refreshable: Record<string, readonly RefreshInput[]> = {
  keys: ['catalog', 'attestations'],
  os_image: ['catalog', 'attestations'],
  shape: ['catalog', 'attestations'],
  image: ['catalog', 'attestations'],
  compose_file: ['catalog', 'attestations'],
  instance_binding: ['attestations'],
  missing_manager: ['attestations'],
  invalid_evidence: ['attestations'],
};

export function canRefreshGolden(error: unknown, input: RefreshInput) {
  if (
    !(error instanceof VerificationError) ||
    error.failure.code !== 'policy.golden_measurements'
  )
    return false;
  const inputs = refreshable[error.failure.details.reason];
  return Array.isArray(inputs) && inputs.includes(input);
}

/** Reuse a signed catalog and its Compose files across independent checks. */
export function createDefaultGoldenMeasurementsVerifier(
  options: CreateDefaultGoldenMeasurementsVerifierParams = {},
): GoldenMeasurementsVerifier {
  const source = createCatalogSource(options);
  return async ({ gateway, models, forceRefresh = false, isRetry = false }) => {
    const evidence = { gateway, models };
    requireEvidence(evidence);
    const current = await source.getCatalog(forceRefresh);
    try {
      return await current.catalog.match(evidence, current.loadCompose);
    } catch (error) {
      if (
        isRetry ||
        current.origin !== 'cached' ||
        !canRefreshGolden(error, 'catalog')
      )
        throw error;
    }
    const fresh = await source.getCatalog(true);
    return fresh.catalog.match(evidence, fresh.loadCompose);
  };
}

/** Check the verified Gateway and a nonempty set of verified model reports. */
export async function verifyGoldenMeasurements({
  gateway,
  models,
  catalog,
  verifier,
  forceRefresh,
}: VerifyGoldenMeasurementsParams): Promise<GoldenMeasurementsResult> {
  requireEvidence({ gateway, models });
  if (catalog !== undefined) {
    if (verifier !== undefined)
      throw new TypeError('Choose either a Golden catalog or a verifier');
    return catalog.match({ gateway, models });
  }
  return runGoldenVerifier(
    verifier ?? createDefaultGoldenMeasurementsVerifier(),
    { gateway, models, forceRefresh },
  );
}

export async function runGoldenVerifier(
  verify: GoldenMeasurementsVerifier,
  input: GoldenVerificationInput,
) {
  const result = await verify({
    ...input,
    forceRefresh: input.forceRefresh ?? false,
    isRetry: input.isRetry ?? false,
  });
  if (!result) fail('invalid_result');
  return result;
}
