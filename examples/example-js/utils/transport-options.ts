import type { SigningAlgo } from '@nearai/inference-sdk';

export function signingAlgorithm(): SigningAlgo {
  const algorithm = process.env.NEARAI_SIGNING_ALGO || 'ed25519';
  if (algorithm !== 'ed25519' && algorithm !== 'ecdsa')
    throw new Error('NEARAI_SIGNING_ALGO must be ed25519 or ecdsa');
  return algorithm;
}

// OHTTP authenticates its key configuration with Ed25519.
export function transportOptions() {
  const signingAlgo = signingAlgorithm();
  const ohttp = process.env.NEARAI_OHTTP === 'true';
  if (ohttp) {
    if (signingAlgo !== 'ed25519') throw new Error('OHTTP requires Ed25519');
    return { signingAlgo, ohttp } as const;
  }
  return { signingAlgo, ohttp } as const;
}
