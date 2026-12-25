export const classicalAlgorithms = ['ecdsa', 'ed25519'] as const;
export type ClassicalSigningAlgo = (typeof classicalAlgorithms)[number];

export const pqAlgorithms = ['ml-dsa-65', 'ml-dsa-87'] as const;
export type PqSigningAlgo = (typeof pqAlgorithms)[number];

export function isPqAlgorithm(algorithm?: string): algorithm is PqSigningAlgo {
  return algorithm === 'ml-dsa-65' || algorithm === 'ml-dsa-87';
}

export const signingAddressBytes = {
  ecdsa: 20,
  ed25519: 32,
  'ml-dsa-65': 64,
  'ml-dsa-87': 64,
} as const;

export const classicalKeys = {
  ecdsa: { suiteId: 1, publicKeyBytes: 64, nonceBytes: 12 },
  ed25519: { suiteId: 2, publicKeyBytes: 32, nonceBytes: 24 },
} as const;

export const pqKeys = {
  'ml-dsa-65': { suiteId: 3, publicKeyBytes: 1952 },
  'ml-dsa-87': { suiteId: 4, publicKeyBytes: 2592 },
} as const;
