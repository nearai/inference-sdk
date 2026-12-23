import { defineConfig } from 'tsup';

export default defineConfig({
  // Keep standalone Cloud API requests independent of inference and verification.
  entry: {
    browser: 'src/browser.ts',
    node: 'src/node.ts',
    models: 'src/cloud-api/models.ts',
    attestation: 'src/cloud-api/attestation.ts',
    signature: 'src/cloud-api/signature.ts',
  },
  format: ['esm'],
  platform: 'neutral',
  target: 'es2022',
  external: [
    'node:crypto',
    'node:https',
    'node:stream',
    './openai.js',
    './anthropic.js',
    './typesafe.js',
  ],
  loader: { '.wasm': 'binary' },
  splitting: true,
  // Only the two public entry points need bundled declarations. Both use the same internal types.
  dts: {
    entry: {
      browser: 'src/browser.ts',
      node: 'src/node.ts',
      shared: 'src/shared.d.ts',
    },
    compilerOptions: { stripInternal: true },
  },
  sourcemap: true,
});
