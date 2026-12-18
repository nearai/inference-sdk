// Only an exact single-peer transport can satisfy an explicit PQ pin.
export const pinnedFetchDigest = new WeakMap<typeof globalThis.fetch, string>();
