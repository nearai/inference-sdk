export function readSigningAlgo(): 'ed25519' | 'ecdsa' {
  const algorithm = process.env.NEARAI_SIGNING_ALGO ?? 'ed25519';
  if (algorithm === 'ed25519' || algorithm === 'ecdsa') return algorithm;
  throw new Error('This example requires ed25519 or ecdsa');
}

// OHTTP authenticates its key configuration with Ed25519.
export function transportOptions() {
  const signingAlgo = readSigningAlgo();
  const ohttp = process.env.NEARAI_OHTTP === 'true';
  if (ohttp) {
    if (signingAlgo !== 'ed25519') throw new Error('OHTTP requires Ed25519');
    return { signingAlgo, ohttp } as const;
  }
  return { signingAlgo, ohttp } as const;
}
