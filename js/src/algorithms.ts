export const classicalAlgorithms = ['ecdsa', 'ed25519'] as const;
export type ClassicalSigningAlgo = (typeof classicalAlgorithms)[number];

export const signingAddressBytes = {
  ecdsa: 20,
  ed25519: 32,
} as const;

export const classicalKeys = {
  ecdsa: { suiteId: 1, publicKeyBytes: 64, nonceBytes: 12 },
  ed25519: { suiteId: 2, publicKeyBytes: 32, nonceBytes: 24 },
} as const;
