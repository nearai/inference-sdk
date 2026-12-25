import { defineConfig } from 'tsdown';

const sdkEntries = {
  browser: 'src/browser.ts',
  node: 'src/node.ts',
};

export default defineConfig({
  entry: {
    ...sdkEntries,
    // Keep standalone browser imports independent of unrelated SDKs and verifiers.
    attestation: 'src/cloud-api/attestation.ts',
    signature: 'src/cloud-api/signature.ts',
    gateway: 'src/attestation/gateway.ts',
    receipt: 'src/response/receipt.ts',
    'openai-resources': 'src/providers/openai.ts',
    'anthropic-resources': 'src/providers/anthropic.ts',
    'typesafe-resources': 'src/providers/typesafe.ts',
  },
  format: 'esm',
  platform: 'neutral',
  target: 'es2022',
  fixedExtension: false,
  deps: {
    neverBundle: [/^node:/, './openai.js', './anthropic.js', './typesafe.js'],
  },
  loader: { '.wasm': 'binary' },
  dts: {
    entry: Object.values(sdkEntries),
    compilerOptions: { stripInternal: true },
  },
  // Embedding sources in the maps would ship the verifier WASM twice.
  sourcemap: true,
  outputOptions: { sourcemapExcludeSources: true },
});
