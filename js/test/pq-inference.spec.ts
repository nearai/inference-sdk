import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { gcm } from '@noble/ciphers/aes.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import {
  bytesToHex,
  concatBytes,
  hexToBytes,
  utf8ToBytes,
} from '@noble/hashes/utils.js';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { KEM_MLKEM768_X25519 } from '@panva/hpke-noble';
import { AEAD_AES_256_GCM, CipherSuite, KDF_HKDF_SHA256 } from 'hpke';
import {
  createChatCompletion,
  createResponseReceipt,
  InferenceClient,
  verifyResponse,
} from '../src/browser';
import {
  decodeE2eeV4RequestFrame,
  encodeE2eeV4ResponseFrame,
} from '../src/inference/e2ee-v4-frames';
import {
  appCompose,
  createModelAttestation,
  createModelQuote,
} from './fixtures';

type Vector = {
  algorithm: 'ml-dsa-65' | 'ml-dsa-87';
  public_key: string;
  xwing_seed: string;
  model: string;
  stream: boolean;
};
const vectors: Vector[] = JSON.parse(
  readFileSync(
    resolve(__dirname, '../../test-fixtures/pq-interop.json'),
    'utf8',
  ),
);
const sse = JSON.parse(
  readFileSync(resolve(__dirname, '../../test-fixtures/pq-sse.json'), 'utf8'),
);
const baseUrl = 'https://example.test/v1';
const path = '/v1/chat/completions';
const zero = Uint8Array.of(0);
const intel = async (quote: string) =>
  createModelQuote({ reportData: Buffer.from(quote, 'hex') });
const verification = { verifiers: { cpu: { intel } } };

function provider(v: Vector) {
  const { model, algorithm, stream } = v;
  const scheme = algorithm === 'ml-dsa-65' ? ml_dsa65 : ml_dsa87;
  const { publicKey, secretKey } = scheme.keygen();
  const address = bytesToHex(sha512(publicKey));
  const name = utf8ToBytes(model);
  const size = Buffer.alloc(4);
  size.writeUInt32BE(name.length);
  const requests: string[] = [];
  let signature: unknown;
  let lookups = 0;
  let reports = 0;
  let gateways = 0;
  function report(query: URLSearchParams) {
    const nonce = query.get('nonce') ?? '';
    const modelQuery = query.has('model');
    const keys = modelQuery
      ? concatBytes(
          utf8ToBytes(`nearai-ephemeral-xwing-${algorithm}-model-key-v1\0`),
          hexToBytes(v.public_key),
          publicKey,
          size,
          name,
        )
      : concatBytes(
          utf8ToBytes(`nearai-gateway-key-v1\0${algorithm}\0`),
          publicKey,
        );
    const digest = bytesToHex(
      sha512(concatBytes(keys, zero, hexToBytes(nonce))),
    );
    const common = {
      signing_algo: algorithm,
      signing_address: address,
      signing_public_key: bytesToHex(publicKey),
      intel_quote: digest,
      report_data: digest,
      request_nonce: nonce,
      event_log: createModelAttestation().eventLog,
      info: { tcb_info: { app_compose: appCompose } },
    };
    if (!modelQuery) {
      gateways++;
      return Response.json({ gateway_attestation: common });
    }
    reports++;
    return Response.json({
      model_attestations: [
        {
          ...common,
          model_name: model,
          key_mode: 'ephemeral',
          encryption_public_key: v.public_key,
        },
      ],
    });
  }

  async function reply(req: Request, pin: string) {
    const raw = new Uint8Array(await req.arrayBuffer());
    const wire = hexToBytes(
      JSON.parse(new TextDecoder().decode(raw)).encrypted_request,
    );
    const flag = Uint8Array.of(Number(stream));
    const bundle = hexToBytes(pin);
    const info = concatBytes(
      utf8ToBytes('nearai-e2ee-request-v4'),
      bundle,
      zero,
      utf8ToBytes(path),
      zero,
      name,
      zero,
      flag,
    );
    const suite = new CipherSuite(
      KEM_MLKEM768_X25519,
      KDF_HKDF_SHA256,
      AEAD_AES_256_GCM,
    );
    const ctx = await suite.SetupRecipient(
      await suite.DeserializePrivateKey(hexToBytes(v.xwing_seed)),
      wire.slice(0, 1120),
      { info },
    );
    const { requestNonce: id, innerJsonBytes } = decodeE2eeV4RequestFrame(
      await ctx.Open(wire.slice(1120), info),
    );
    expect(JSON.parse(new TextDecoder().decode(innerJsonBytes))).toMatchObject({
      model,
      stream,
    });
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const suffix = concatBytes(zero, bundle.slice(0, 1), id, salt);
    const key = await ctx.Export(
      concatBytes(utf8ToBytes('nearai-e2ee-response-key-v4'), suffix),
      32,
    );
    const nonce = await ctx.Export(
      concatBytes(utf8ToBytes('nearai-e2ee-response-nonce-v4'), suffix),
      12,
    );
    function seal(kind: number, index: number, data: unknown) {
      const counter = Buffer.alloc(8);
      counter.writeUInt32BE(index, 4);
      const aad = concatBytes(
        utf8ToBytes('nearai-e2ee-response-v4'),
        bundle,
        zero,
        id,
        zero,
        salt,
        zero,
        utf8ToBytes(path),
        zero,
        flag,
        zero,
        Uint8Array.of(kind),
        zero,
        counter,
        Uint8Array.of(Number(kind !== 2)),
      );
      const iv = nonce.slice();
      iv[11] ^= index;
      const frame = encodeE2eeV4ResponseFrame(
        utf8ToBytes(JSON.stringify(data)),
      );
      return bytesToHex(concatBytes(salt, gcm(key, iv, aad).encrypt(frame)));
    }
    const body = { id: 'r.1', choices: [] };
    const response = stream
      ? [
          sse.keepalive,
          'data: ',
          JSON.stringify({
            id: '',
            encrypted_event: seal(2, 0, { id: ' ', choices: [] }),
          }),
          '\n\ndata: ',
          JSON.stringify({ encrypted_event: seal(2, 1, body) }),
          '\n\ndata: ',
          JSON.stringify({ encrypted_end: seal(3, 2, { chunk_count: 2 }) }),
          '\n\n',
          sse.done,
        ].join('')
      : JSON.stringify({ encrypted_response: seal(1, 0, body) });
    const text = JSON.stringify([
      'nearai-e2ee-receipt-v1',
      algorithm,
      address,
      pin.slice(2),
      bytesToHex(id),
      path,
      model,
      stream,
      'success',
      bytesToHex(sha512(raw)),
      bytesToHex(sha512(utf8ToBytes(response))),
    ]);
    signature = sign('provider_tee', text);
    return new Response(response, {
      headers: {
        'content-type': stream ? 'text/event-stream' : 'application/json',
      },
    });
  }
  function sign(kind: 'gateway' | 'provider_tee', text: string) {
    return {
      signing_address: address,
      signing_algo: algorithm,
      signature_kind: kind,
      text,
      signature: bytesToHex(scheme.sign(utf8ToBytes(text), secretKey)),
    };
  }
  const fetch: typeof globalThis.fetch = async (input, init) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    if (url.pathname.endsWith('/attestation/report'))
      return report(url.searchParams);
    if (url.pathname.endsWith('/signature/r.1')) {
      lookups++;
      if (lookups === 1) return new Response(null, { status: 404 });
      if (lookups === 2)
        return Response.json({
          status: 'unavailable',
        });
      return Response.json(signature);
    }
    if (url.pathname.endsWith('/signature/header-id'))
      return Response.json(signature);
    const pin = request.headers.get('x-model-pub-key') ?? '';
    requests.push(pin);
    if (pin) return reply(request, pin);
    const result = Response.json(
      { id: 'body-id', data: [{ embedding: [1] }] },
      { headers: { 'Inference-Id': 'header-id' } },
    );
    signature = sign(
      'gateway',
      JSON.stringify([
        'nearai-gateway-receipt-v1',
        algorithm,
        address,
        'header-id',
        bytesToHex(sha256(new Uint8Array(await request.arrayBuffer()))),
        bytesToHex(sha256(new Uint8Array(await result.clone().arrayBuffer()))),
      ]),
    );
    return result;
  };
  return {
    fetch,
    requests,
    get lookups() {
      return lookups;
    },
    get gateways() {
      return gateways;
    },
    get reports() {
      return reports;
    },
  };
}

afterEach(() => {
  jest.restoreAllMocks();
});

for (const v of vectors) {
  test(`client and standalone round-trip ${v.algorithm}, stream=${v.stream}`, async () => {
    const server = provider(v);
    jest.spyOn(globalThis, 'fetch').mockImplementation(server.fetch);
    const client = new InferenceClient({
      baseUrl,
      apiKey: 'test',
      signingAlgo: v.algorithm,
      e2ee: true,
      gatewayVerification: verification,
      modelVerification: verification,
    });
    const deployment = await client.verifyDeployment(v.model);
    const body = { model: v.model, messages: [], stream: v.stream };
    const request = new Request(new URL(path, baseUrl), {
      method: 'POST',
      body: JSON.stringify(body),
    });
    const result = await client.fetch(request);
    expect(await result.text()).toContain('r.1');
    expect((await client.verifyResponse('r.1')).signatureKind).toBe(
      'provider_tee',
    );
    expect(server.lookups).toBe(3);
    const receipt = createResponseReceipt();
    const response = await createChatCompletion(body, {
      baseUrl,
      apiKey: 'test',
      modelKey: deployment.modelKey,
      e2ee: true,
      receipt,
    });
    if (Symbol.asyncIterator in response) {
      const ids = [];
      for await (const chunk of response) if (chunk.id) ids.push(chunk.id);
      expect(ids).toEqual(['r.1']);
    } else expect(response.id).toBe('r.1');
    expect(receipt.id).toBe('r.1');
    const { signature } = await verifyResponse(receipt, {
      baseUrl,
      ...deployment,
    });
    await verifyResponse(receipt, { ...deployment, signature });
    expect(server.lookups).toBe(4);
    const key = deployment.modelKey;
    if (!key || !('encryptionPublicKey' in key))
      throw new Error('missing PQ model key');
    expect(server.requests).toEqual([key.modelKeyId, key.modelKeyId]);
    expect(server.reports).toBe(1);
    expect(server.gateways).toBe(2);
  });
}

test('PQ retires a rejected key without replaying the prompt, including standalone calls', async () => {
  const v = vectors[0];
  const server = provider(v);
  let posts = 0;
  const fetch: typeof globalThis.fetch = async (input, init) => {
    const request = new Request(input, init);
    if (request.method !== 'POST') return server.fetch(request);
    posts++;
    return Response.json(
      { error: { code: 'stale_model_key' } },
      { status: 409, headers: { 'retry-after-ms': '0' } },
    );
  };
  jest.spyOn(globalThis, 'fetch').mockImplementation(fetch);
  const options = {
    baseUrl,
    apiKey: 'test',
    signingAlgo: v.algorithm,
    e2ee: true,
    maxRetries: 1,
  };
  const client = new InferenceClient({
    ...options,
    gatewayVerification: verification,
    modelVerification: verification,
  });
  const { modelKey } = await client.verifyDeployment(v.model);
  const body = { model: v.model, messages: [] };
  await expect(client.chat.completions.create(body)).rejects.toThrow();
  expect(posts).toBe(1);
  await client.verifyDeployment(v.model);
  expect(server.reports).toBe(2);
  await expect(
    createChatCompletion(body, { ...options, modelKey }),
  ).rejects.toThrow();
  expect(posts).toBe(2);
});

test.each(['embeddings', 'rerank', 'score', 'images/generations'])(
  'PQ plaintext %s verifies the header ID',
  async (endpoint) => {
    const v = vectors[0];
    const server = provider(v);
    jest.spyOn(globalThis, 'fetch').mockImplementation(server.fetch);
    const client = new InferenceClient({
      baseUrl,
      apiKey: 'test',
      signingAlgo: v.algorithm,
      gatewayVerification: verification,
    });
    const response = await client.fetch([baseUrl, endpoint].join('/'), {
      method: 'POST',
      body: JSON.stringify({ model: v.model }),
    });
    await response.json();
    expect(server.requests).toEqual(['']);
    expect(server.reports).toBe(0);
    await expect(client.verifyResponse('body-id')).rejects.toMatchObject({
      failure: { code: 'api.completion_not_found' },
    });
    expect((await client.verifyResponse('header-id')).signatureKind).toBe(
      'gateway',
    );
  },
);
