import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { build } from 'esbuild';

test('Gateway-only browser bundles exclude the model verifier WASM', async () => {
  const { outputFiles } = await build({
    stdin: {
      contents: 'export { verifyGatewayAttestation } from "../dist/index.js"',
      resolveDir: import.meta.dirname,
    },
    bundle: true,
    format: 'esm',
    platform: 'browser',
    target: 'es2022',
    minify: true,
    write: false,
  });
  const wasm = readFileSync(
    new URL('../src/wasm/snp-tdx-verifier.wasm', import.meta.url),
  );
  assert.ok(!outputFiles[0].text.includes(wasm.toString('base64')));
});
