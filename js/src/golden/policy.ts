import type {
  VerifiedGatewayAttestation,
  VerifiedModelAttestation,
} from '../types/verification';
import { VerificationError } from '../utils/errors';

export type GoldenEvidence = {
  readonly gateway: VerifiedGatewayAttestation;
  readonly models: readonly VerifiedModelAttestation[];
};

export function requireEvidence({ gateway, models }: GoldenEvidence) {
  if (!Array.isArray(models) || models.length === 0)
    throw new VerificationError({ code: 'policy.model_attestation_required' });
  if (!gateway?.signer?.signingAddress) fail('invalid_evidence');
}

export function isMapping(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

// Date.parse also accepts local times and normalizes impossible calendar dates.
export function validTimestamp(value: string) {
  if (
    !/^(?!0000)\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.test(
      value,
    )
  )
    return false;
  const day = value.slice(0, 10);
  return (
    Number.isFinite(Date.parse(value)) &&
    new Date(day).toISOString().slice(0, 10) === day
  );
}

export function fail(reason: string): never {
  throw new VerificationError({
    code: 'policy.golden_measurements',
    details: { reason },
  });
}

export type DeploymentKind = 'cloud_api' | 'inference';
type ValidityWindow = {
  valid_from: string;
  revoked_at?: string;
};

// Track the earliest revocation while checking the reports and downloading files.
export class GoldenDecision {
  readonly now = Date.now();
  #first?: { at: number; reason: string };

  check(entry: ValidityWindow | undefined, reason: string) {
    if (!entry || !(Date.parse(entry.valid_from) <= this.now)) fail(reason);
    if (entry.revoked_at === undefined) return;
    const at = Date.parse(entry.revoked_at);
    if (!(this.now < at)) fail(reason);
    if (!this.#first || at < this.#first.at) this.#first = { at, reason };
  }

  finish() {
    if (this.#first && Date.now() >= this.#first.at) fail(this.#first.reason);
  }
}
