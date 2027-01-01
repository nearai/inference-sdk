// Regenerate test-fixtures/pq-receipts.json from fixed test seeds:
// node js/test/generate-pq-receipts.mjs
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

const digest = (name, data) => createHash(name).update(data).digest('hex');
const hex = (bytes) => Buffer.from(bytes).toString('hex');

const model = 'test/model';
const path = '/v1/chat/completions';
const responseId = 'response-id';
const requestNonce = '42'.repeat(16);
const request = JSON.stringify({
  model,
  stream: false,
  encrypted_request: 'aa',
});
const response = JSON.stringify({ encrypted_response: 'bb' });

const cases = [
  { algorithm: 'ml-dsa-65', scheme: ml_dsa65, suite: '03' },
  { algorithm: 'ml-dsa-87', scheme: ml_dsa87, suite: '04' },
].map(({ algorithm, scheme, suite }) => {
  const signer = scheme.keygen(new Uint8Array(32).fill(1));
  const other = scheme.keygen(new Uint8Array(32).fill(2));
  const address = digest('sha512', signer.publicKey);
  const modelKeyId = suite + '11'.repeat(64);

  const receipt = (kind, fields) => {
    const signedText = JSON.stringify(fields);
    const message = Buffer.from(signedText);
    const sign = (key, context) =>
      hex(scheme.sign(message, key, { extraEntropy: false, context }));
    // FIPS 204 section 5.4: domain 1, empty context, SHA-512 OID, digest.
    const prehashed = Buffer.from(
      `01000609608648016503040203${digest('sha512', message)}`,
      'hex',
    );
    return {
      kind,
      signedText,
      signature: sign(signer.secretKey),
      rejected: {
        'another key': sign(other.secretKey),
        'nonempty context': sign(signer.secretKey, Buffer.from('receipt')),
        'HashML-DSA with SHA-512': hex(
          scheme.internal.sign(prehashed, signer.secretKey, {
            extraEntropy: false,
          }),
        ),
      },
    };
  };

  return {
    algorithm,
    publicKey: hex(signer.publicKey),
    address,
    modelKeyId,
    receipts: [
      receipt('gateway', [
        'nearai-gateway-receipt-v1',
        algorithm,
        address,
        responseId,
        digest('sha256', request),
        digest('sha256', response),
      ]),
      receipt('provider_tee', [
        'nearai-e2ee-receipt-v1',
        algorithm,
        address,
        modelKeyId.slice(2),
        requestNonce,
        path,
        model,
        false,
        'success',
        digest('sha512', request),
        digest('sha512', response),
      ]),
    ],
  };
});

// Each edit replaces the start of a valid hex signature with `head`,
// removes `drop` characters from its end, then appends `tail`.
const edits = [
  { name: 'changed challenge', head: '00000000', drop: 0, tail: '' },
  { name: 'invalid hint count', head: '', drop: 2, tail: 'ff' },
  { name: 'one byte short', head: '', drop: 2, tail: '' },
  { name: 'one extra byte', head: '', drop: 0, tail: '00' },
  { name: 'odd hex length', head: '', drop: 1, tail: '' },
  { name: 'invalid hex', head: '', drop: 2, tail: 'zz' },
];

writeFileSync(
  new URL('../../test-fixtures/pq-receipts.json', import.meta.url),
  `${JSON.stringify(
    { model, path, responseId, requestNonce, request, response, edits, cases },
    null,
    2,
  )}\n`,
);
