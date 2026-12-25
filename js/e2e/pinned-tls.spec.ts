import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { getCACertificates, setDefaultCACertificates } from 'node:tls';
import { createPinnedTlsFetch } from '@nearai/inference-sdk';

function localCertificate(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'sdk-tls-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const key = join(dir, 'key.pem');
  const cert = execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-nodes',
      '-keyout',
      key,
      '-subj',
      '/CN=localhost',
      '-addext',
      'subjectAltName=IP:127.0.0.1',
    ],
    { stdio: ['ignore', 'pipe', 'pipe'] },
  );
  const roots = getCACertificates();
  t.after(() => setDefaultCACertificates(roots));
  setDefaultCACertificates([cert]);
  return { key: readFileSync(key), cert };
}

test('pinned fetch reuses a verified connection and isolates different pins', async (t) => {
  const credentials = localCertificate(t);
  const spki = new X509Certificate(credentials.cert).publicKey.export({
    type: 'spki',
    format: 'der',
  });
  const pin = createHash('sha256').update(spki).digest('hex');
  let connections = 0;
  let requests = 0;
  const server = createServer(credentials, (_request, response) => {
    requests++;
    response.end('ok');
  });
  server.on('secureConnection', () => connections++);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  const url = `https://127.0.0.1:${address.port}`;

  const fetch = createPinnedTlsFetch(pin);
  assert.equal(await (await fetch(url)).text(), 'ok');
  assert.equal(await (await fetch(url)).text(), 'ok');
  assert.equal(connections, 1);

  const other = createPinnedTlsFetch('00'.repeat(32));
  await assert.rejects(other(url), {
    failure: { code: 'binding.spki_fingerprint_mismatch' },
  });
  assert.equal(requests, 2);
});
