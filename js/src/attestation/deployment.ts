import type { Awaitable } from '../types/shared';
import type { AttestationPolicy } from '../types/verification';
import { inputError, VerificationError } from '../utils/errors';

// A client policy can be structurally assignable to a single-report policy.
export function requireHardwarePolicy(policy?: AttestationPolicy) {
  if (policy && 'deployment' in policy && policy.deployment !== undefined) {
    throw inputError({
      field: 'policy.deployment',
      reason: 'unsupported_policy',
    });
  }
}

type DeploymentCheck<T> = (input: T) => Awaitable<void>;

export async function runDeploymentPolicy<T>(
  input: T,
  policy: DeploymentCheck<T> | undefined,
): Promise<void> {
  if (policy === undefined) return;
  try {
    // A policy may retain its input. Keep the measurements used by Golden private.
    await policy(structuredClone(input));
  } catch (cause) {
    throw new VerificationError(
      { code: 'policy.deployment_rejected' },
      { cause },
    );
  }
}
