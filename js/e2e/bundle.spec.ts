import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { createPinnedTlsFetch } from '@nearai/inference-sdk';
import { build } from 'esbuild';

test('the package root exposes Gateway TLS pinning in Node.js', () => {
  assert.equal(typeof createPinnedTlsFetch, 'function');
});

function browserBundle(exports: string) {
  return build({
    stdin: {
      contents: `export { ${exports} } from "@nearai/inference-sdk"`,
      resolveDir: import.meta.dirname,
    },
    bundle: true,
    format: 'esm',
    platform: 'browser',
    target: 'es2022',
    minify: true,
    write: false,
    metafile: true,
  });
}

async function includesWasm(exports: string) {
  const { outputFiles } = await browserBundle(exports);
  const wasm = readFileSync(
    new URL('../src/wasm/snp-tdx-verifier.wasm', import.meta.url),
  );
  return outputFiles[0].text.includes(wasm.toString('base64'));
}

test('standalone queries exclude provider SDKs and DCAP', async () => {
  const { metafile } = await browserBundle(`
    supportsNearModelAttestation,
    fetchGatewayAttestation, fetchModelAttestations, fetchCompletionSignature
  `);
  const [bundle] = Object.values(metafile.outputs);
  for (const path of Object.keys(bundle.inputs)) {
    assert.doesNotMatch(
      path,
      /node_modules\/(?:openai|@anthropic-ai\/sdk|@typesafe-ai\/sdk|@phala\/dcap-qvl)\//,
    );
  }
});

for (const [name, expected] of [
  ['verifyGatewayAttestation', []],
  ['createResponseReceipt', []],
  ['createChatCompletion', ['openai']],
  ['createEmbedding', ['openai']],
  ['generateImage', ['openai']],
  ['createMessage', ['@anthropic-ai/sdk']],
  ['systemOne', ['@typesafe-ai/sdk']],
] as const) {
  test(`${name} bundles only the provider SDK it uses`, async () => {
    const { metafile } = await browserBundle(name);
    const paths = Object.keys(Object.values(metafile.outputs)[0].inputs);
    const providers = ['openai', '@anthropic-ai/sdk', '@typesafe-ai/sdk'];
    const included = providers.filter((sdk) =>
      paths.some((path) => path.includes(`node_modules/${sdk}/`)),
    );
    assert.deepEqual(included, expected);
  });
}

test('Gateway-only browser bundles exclude the model verifier WASM', async () => {
  assert.equal(
    await includesWasm(
      'fetchGatewayAttestation, fetchGatewayCollateral, verifyGatewayAttestation',
    ),
    false,
  );
});

test('model verification includes the WASM in browser bundles', async () => {
  assert.equal(await includesWasm('verifyModelAttestation'), true);
});
