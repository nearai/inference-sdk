import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { sha512 } from '@noble/hashes/sha512';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import {
  InferenceClient,
  type PQModelBinding,
  verifyPQGatewayBinding,
  verifyPQModelBinding,
  verifyPQReceipt,
} from '../src';
import {
  checkPQStreamId,
  exchange,
  lookupPQReceipt,
} from '../src/core/pq-request';

const cases = JSON.parse(
  readFileSync(resolve(__dirname, '../../test-fixtures/pq-v4.json'), 'utf8'),
);

for (const c of cases) {
  test(`PQ binding ${c.algorithm} TLS=${c.tls}`, () => {
    const input: PQModelBinding = {
      algorithm: c.algorithm,
      model: c.model,
      encryption: new Uint8Array(1216).fill(0x11),
      signing: new Uint8Array(c.signing_size).fill(0x22),
      nonce: new Uint8Array(32).fill(0x33),
      tls: c.tls ? new Uint8Array(32).fill(0x44) : undefined,
      reportData: hexToBytes(c.report_data),
    };
    expect(verifyPQModelBinding(input)).toBe(c.pin);
    for (const changed of [
      { nonce: new Uint8Array(32) },
      { signing: input.signing.slice(1) },
      { encryption: new Uint8Array(1216) },
      { model: 'other' },
      {
        algorithm: c.algorithm === 'ml-dsa-65' ? 'ml-dsa-87' : 'ml-dsa-65',
      } as const,
    ]) {
      expect(() => verifyPQModelBinding({ ...input, ...changed })).toThrow();
    }
  });
}

test.each([{}, { id: '' }, { id: '  ' }])(
  'waits for the first usable PQ stream ID after %j',
  (first) => {
    const pending = checkPQStreamId(undefined, first, {}, true);
    expect(pending).toBeUndefined();
    expect(first).not.toHaveProperty('id');

    const current = checkPQStreamId(pending, { id: 'a' }, { id: 'a' }, true);
    expect(current).toBe('a');
    expect(checkPQStreamId(current, {}, { id: 'a' }, false)).toBe('a');
    expect(() => checkPQStreamId(current, { id: 'b' }, {}, true)).toThrow();
    expect(() => checkPQStreamId(current, {}, { id: 'b' }, false)).toThrow();
  },
);

test('a rejected quote stops the request before inference', async () => {
  const signing = new Uint8Array(1952);
  const verifyQuote = jest.fn(async () => {
    throw new Error('quote policy rejected');
  });
  const fetch = jest.fn(async (input: RequestInfo | URL) => {
    const url = new URL(input instanceof Request ? input.url : input);
    return Response.json({
      signing_algo: 'ml-dsa-65',
      model_name: cases[0].model,
      request_nonce: url.searchParams.get('nonce'),
      key_mode: 'ephemeral',
      signing_address: bytesToHex(sha512(signing)),
      signing_public_key: bytesToHex(signing),
      encryption_public_key: bytesToHex(new Uint8Array(1216)),
    });
  });

  await expect(
    exchange(
      {
        baseUrl: 'https://example.test',
        apiKey: '',
        algorithm: 'ml-dsa-65',
        tls: new Uint8Array(32),
        fetch,
        verifyQuote,
      },
      '/v1/embeddings',
      { model: cases[0].model },
    ),
  ).rejects.toMatchObject({ code: 'binding_failed' });
  expect(fetch).not.toHaveBeenCalled();

  await expect(
    exchange(
      {
        baseUrl: 'https://example.test',
        apiKey: '',
        algorithm: 'ml-dsa-65',
        fetch,
        verifyQuote,
      },
      '/v1/embeddings',
      { model: cases[0].model },
    ),
  ).rejects.toThrow('quote policy rejected');

  expect(verifyQuote).toHaveBeenCalledTimes(1);
  expect(fetch).toHaveBeenCalledTimes(1);
});

for (const c of JSON.parse(
  readFileSync(
    resolve(__dirname, '../../test-fixtures/pq-gateway.json'),
    'utf8',
  ),
)) {
  test('gateway receipt ' + c.algorithm, () => {
    const input = {
      algorithm: c.algorithm,
      nonce: hexToBytes(c.nonce),
      report: c.report,
      tls: c.tls ? hexToBytes(c.tls) : undefined,
      reportData: hexToBytes(c.report_data),
    };
    const key = verifyPQGatewayBinding(input);
    expect(() =>
      verifyPQGatewayBinding({ ...input, reportData: new Uint8Array(64) }),
    ).toThrow();
    const request = Uint8Array.of(1);
    const response = Uint8Array.of(2);
    key.verifyReceipt('id', request, response, c.receipt);
    expect(() =>
      key.verifyReceipt('id', response, request, c.receipt),
    ).toThrow();
    expect(() =>
      key.verifyReceipt('id', request, response, {
        ...c.receipt,
        signature_kind: 'provider_tee',
      }),
    ).toThrow();
    expect(() =>
      key.verifyReceipt('id', request, response, {
        ...c.receipt,
        signature: '00'.repeat(c.receipt.signature.length / 2),
      }),
    ).toThrow();
  });
}

for (const v of JSON.parse(
  readFileSync(
    resolve(__dirname, '../../test-fixtures/pq-interop.json'),
    'utf8',
  ),
)) {
  test(`SNP model policy for ${v.algorithm}`, async () => {
    const envelope = readFileSync(
      resolve(__dirname, '../../test-fixtures/turin-with-chain.scale'),
    ).toString('hex');
    const tdxQuote = jest.fn(async () => {
      throw new Error('unexpected Intel verification');
    });

    for (const [proof, expected] of [
      [envelope, 'policy.tcb_status_not_allowed'],
      [envelope.slice(0, 8), 'quote.verification_failed'],
    ]) {
      const fetch = jest.fn(async (input: RequestInfo | URL) => {
        const url = new URL(input instanceof Request ? input.url : input);
        return Response.json({
          model_name: v.model,
          key_mode: 'ephemeral',
          request_nonce: url.searchParams.get('nonce'),
          signing_algo: v.algorithm,
          signing_address: v.receipt.signing_address,
          signing_public_key: v.signing_key,
          encryption_public_key: v.public_key,
          info: { tcb_info: { app_compose: '{}' } },
          intel_quote: proof === envelope ? '' : 'aa',
          event_log: [],
          dstack_attestation: proof,
        });
      });
      const request = exchange(
        {
          algorithm: v.algorithm,
          baseUrl: 'https://example.test',
          apiKey: '',
          fetch,
          policy: { acceptedTcbStatuses: [] },
          verifiers: { tdxQuote },
        },
        '/v1/chat/completions',
        { model: v.model },
      );

      await expect(request).rejects.toMatchObject({
        code: 'binding_failed',
        cause: { failure: { code: expected } },
      });
      expect(tdxQuote).not.toHaveBeenCalled();
      expect(fetch).toHaveBeenCalledTimes(1);
    }
  });

  test(`replica recovery ${v.algorithm}`, async () => {
    const failures = [
      [429, 'rate_limit_exceeded'],
      [503, ''],
      [429, 'ephemeral_replica_unavailable'],
      [503, 'ephemeral_replica_unavailable'],
      [409, 'stale_model_key'],
      [503, ''],
    ] as const;
    const pins: string[] = [];
    const challenges = new Set<string>();
    const alternate = hexToBytes(v.signing_key);
    alternate[0] ^= 1;
    const fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
      if (init?.method === 'POST') {
        const [status, code] = failures[pins.length];
        pins.push(new Headers(init.headers).get('X-Model-Pub-Key') ?? '');
        return Response.json({ error: { code } }, { status });
      }
      const url = new URL(input instanceof Request ? input.url : input);
      const nonce = url.searchParams.get('nonce') ?? '';
      challenges.add(nonce);
      return Response.json({
        model_attestations: [hexToBytes(v.signing_key), alternate].map(
          (key) => ({
            model_name: 'm',
            key_mode: 'ephemeral',
            signing_algo: v.algorithm,
            signing_address: bytesToHex(sha512(key)),
            signing_public_key: bytesToHex(key),
            encryption_public_key: v.public_key,
            request_nonce: nonce,
          }),
        ),
      });
    };
    const owner = {};
    for (const [index, [status]] of failures.entries()) {
      const request = exchange(
        {
          algorithm: v.algorithm,
          baseUrl: 'https://example.test',
          apiKey: '',
          fetch,
          verifyQuote: async (report, nonce) =>
            sha512
              .create()
              .update(
                new TextEncoder().encode(
                  `nearai-ephemeral-xwing-${v.algorithm}-model-key-v1\0`,
                ),
              )
              .update(hexToBytes(v.public_key))
              .update(hexToBytes(String(report.signing_public_key)))
              .update(Uint8Array.of(0, 0, 0, 1, 109, 0))
              .update(nonce)
              .digest(),
        },
        '/v1/embeddings',
        { model: 'm' },
        owner,
      );
      await expect(request).rejects.toMatchObject({ status });
      expect(pins).toHaveLength(index + 1);
    }

    const first = pins[0];
    const second = pins[3];
    expect(first).not.toBe(second);
    expect(pins).toEqual([first, first, first, second, first, second]);
    expect(challenges.size).toBe(2);
  });

  test(`fresh and cached challenge ${v.algorithm}`, async () => {
    let challenge = '';
    let posts = 0;
    let gets = 0;
    const fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
      if (init?.method === 'POST') {
        posts++;
        return new Response(null, { status: 503 });
      }
      const url = new URL(input instanceof Request ? input.url : input);
      challenge = url.searchParams.get('nonce') ?? '';
      gets++;
      return Response.json({
        model_name: 'm',
        key_mode: 'ephemeral',
        signing_algo: v.algorithm,
        signing_address: v.receipt.signing_address,
        signing_public_key: v.signing_key,
        encryption_public_key: v.public_key,
        request_nonce: gets === 1 ? '00'.repeat(32) : challenge,
      });
    };
    const verifyQuote = jest.fn(async (_report: unknown, nonce: Uint8Array) => {
      expect(bytesToHex(nonce)).toBe(challenge);
      const digest = sha512
        .create()
        .update(
          new TextEncoder().encode(
            `nearai-ephemeral-xwing-${v.algorithm}-model-key-v1\0`,
          ),
        )
        .update(hexToBytes(v.public_key))
        .update(hexToBytes(v.signing_key))
        .update(Uint8Array.of(0, 0, 0, 1, 109, 0))
        .update(nonce)
        .digest();
      nonce.fill(0);
      return digest;
    });
    const options = {
      algorithm: v.algorithm,
      baseUrl: 'https://example.test',
      apiKey: '',
      fetch,
      verifyQuote,
    };
    class PolicyClient extends InferenceClient {
      verifiers(model: string) {
        return this.getModelVerifiers(model);
      }
    }
    const client = new PolicyClient({ deploymentPolicy: () => {} });
    const request = () =>
      exchange(
        { ...options, verifiers: client.verifiers('m') },
        '/v1/embeddings',
        { model: 'm' },
        client,
      );
    expect(client.verifiers('m')).not.toBe(client.verifiers('other'));

    await expect(request()).rejects.toMatchObject({ code: 'binding_failed' });
    expect(verifyQuote).not.toHaveBeenCalled();
    expect(posts).toBe(0);

    await expect(request()).rejects.toMatchObject({
      code: 'replica_error',
      status: 503,
    });
    verifyQuote.mockImplementationOnce(async (_report, nonce) => {
      expect(bytesToHex(nonce)).toBe(challenge);
      throw new Error('GPU challenge mismatch');
    });
    await expect(request()).rejects.toThrow('GPU challenge mismatch');
    expect([gets, posts]).toEqual([2, 1]);
  });

  test(`receipt recovery after interrupted read ${v.algorithm}`, async () => {
    const record = {
      algorithm: v.algorithm,
      id: 'r.1',
      address: v.receipt.signing_address,
      text: v.receipt.text,
      publicKey: v.signing_key,
    };
    const interrupted = async () =>
      new Response(
        new ReadableStream({
          start(controller) {
            controller.error(new TypeError('interrupted'));
          },
        }),
      );

    const receipt = { ...v.receipt, signature_kind: 'provider_tee' };
    await expect(
      lookupPQReceipt(async () => Response.json(v.receipt), record),
    ).rejects.toMatchObject({ code: 'invalid_receipt' });
    const recover = jest
      .fn(interrupted)
      .mockImplementationOnce(interrupted)
      .mockImplementationOnce(async () => Response.json(receipt));
    await expect(lookupPQReceipt(recover, record)).resolves.toEqual(receipt);
    expect(recover).toHaveBeenCalledTimes(2);

    const unavailable = jest.fn(interrupted);
    await expect(lookupPQReceipt(unavailable, record)).rejects.toMatchObject({
      code: 'receipt_unavailable',
      record,
    });
    expect(unavailable).toHaveBeenCalledTimes(3);

    for (const body of ['{', Uint8Array.of(255)]) {
      const malformed = jest.fn(async () => new Response(body));
      await expect(lookupPQReceipt(malformed, record)).rejects.toMatchObject({
        code: 'invalid_receipt',
      });
      expect(malformed).toHaveBeenCalledTimes(1);
    }
  });

  test('exact ML-DSA transcript ' + v.algorithm, () => {
    const record = {
      algorithm: v.algorithm,
      id: 'r.1',
      address: v.receipt.signing_address,
      text: v.receipt.text,
      publicKey: v.signing_key,
    };
    const hash = (text: string) =>
      bytesToHex(sha512(new TextEncoder().encode(text)));
    expect(JSON.parse(record.text).slice(-2)).toEqual([
      hash(v.request),
      hash(v.response),
    ]);
    verifyPQReceipt(record, v.receipt);
    expect(() =>
      verifyPQReceipt(record, { ...v.receipt, signature_kind: 'gateway' }),
    ).toThrow();
    expect(() =>
      verifyPQReceipt({ ...record, text: record.text + ' ' }, v.receipt),
    ).toThrow();
  });
}

test('oversized chunked attestation cancels the stream before verification', async () => {
  const cancel = jest.fn();
  const stream = new ReadableStream({
    pull(controller) {
      controller.enqueue(new Uint8Array(1 << 20));
    },
    cancel,
  });
  const fetch = jest.fn(async () => new Response(stream));
  await expect(
    exchange(
      {
        algorithm: 'ml-dsa-65',
        baseUrl: 'https://example.test',
        apiKey: '',
        fetch,
      },
      '/v1/embeddings',
      { model: 'm' },
    ),
  ).rejects.toMatchObject({ code: 'response_too_large' });
  expect(fetch).toHaveBeenCalledTimes(1);
  expect(cancel).toHaveBeenCalledTimes(1);
});

test.each(['ml-dsa-65', 'ml-dsa-87'] as const)(
  'requires Gateway E2EE v4 with %s',
  (signingAlgo) => {
    expect(() => new InferenceClient({ signingAlgo })).toThrow();
    expect(
      () => new InferenceClient({ signingAlgo, e2ee: true, e2eeVersion: 3 }),
    ).toThrow();
  },
);
