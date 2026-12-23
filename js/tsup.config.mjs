import { defineConfig } from 'tsup';

export default defineConfig({
  // Split standalone operations so each browser import pulls in only its own dependencies.
  entry: {
    browser: 'src/browser.ts',
    node: 'src/node.ts',
    models: 'src/cloud-api/models.ts',
    attestation: 'src/cloud-api/attestation.ts',
    signature: 'src/cloud-api/signature.ts',
    gateway: 'src/attestation/gateway.ts',
    receipt: 'src/receipts/receipt.ts',
    'openai-resources': 'src/cloud-api/inference/openai.ts',
    'anthropic-messages': 'src/cloud-api/inference/anthropic.ts',
    'systemone-client': 'src/cloud-api/inference/typesafe.ts',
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
  treeshake: { moduleSideEffects: false },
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
