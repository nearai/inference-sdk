import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { gcm } from '@noble/ciphers/aes';
import { sha512 } from '@noble/hashes/sha512';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { KEM_MLKEM768_X25519 } from '@panva/hpke-noble';
import {
  AEAD_AES_256_GCM,
  CipherSuite,
  KDF_HKDF_SHA256,
  type RecipientContext,
} from 'hpke';
import {
  ApiError,
  AttestationClient,
  type E2eeModelKey,
  InferenceClient,
  prepareE2eeChatRequest,
  prepareE2eeV4Request,
  VerificationError,
  verifyGatewayAttestation,
  verifyGatewayResponse,
  verifyModelAttestation,
  verifyModelResponse,
} from '../src';
import {
  decodeCompletionSignature,
  decodeGatewayAttestationReport,
} from '../src/boundaries/cloud-api';
import {
  decodeE2eeV4RequestFrame,
  E2EE_V4_FRAME_KIND_RESPONSE,
  E2EE_V4_FRAME_KIND_STREAM_END,
  E2EE_V4_FRAME_KIND_STREAM_EVENT,
  E2EE_V4_REQUEST_DOMAIN,
  E2EE_V4_RESPONSE_DOMAIN,
} from '../src/core/e2ee-v4';
import {
  checkPQStreamId,
  exchange,
  lookupPQReceipt,
  modelReceiptText,
  pqStreamData,
  verifyPQReceipt,
} from '../src/core/pq-e2ee-v4';
import {
  modelKeyPin,
  type PQModelBinding,
  verifyPQModelBinding,
} from '../src/core/pq-model';
import { retryInference } from '../src/core/retry';
import { getSseRecordData, takeCompleteSseRecords } from '../src/utils/sse';
import {
  appCompose,
  createModelAttestation,
  createModelQuote,
} from './fixtures';
import {
  baseUrl,
  createTestGateway,
  eventLog,
  GoldenTestClient,
  inferenceClientOptions,
} from './inference-client-fixtures';

const cases = JSON.parse(
  readFileSync(resolve(__dirname, '../../test-fixtures/pq-v4.json'), 'utf8'),
);

for (const c of cases) {
  if (!c.tls)
    test(`model attestation binds both keys with custom AMD verification for ${c.algorithm}`, async () => {
      const signing = Buffer.alloc(c.signing_size, 0x22);
      const nonce = '33'.repeat(32);
      // Match the synthetic envelope's report data to the authenticated claims.
      const envelope = readFileSync(
        resolve(__dirname, '../../test-fixtures/custom-snp.scale'),
      );
      envelope.set(hexToBytes(c.report_data), envelope.length - 65);
      const attestation = createModelAttestation({
        appCompose: '{}',
        dstackAttestation: envelope.toString('hex'),
        nonce,
        modelName: c.model,
        keyMode: 'ephemeral',
        signer: {
          signingAlgo: c.algorithm,
          signingAddress: bytesToHex(sha512(signing)),
        },
        signingPublicKey: signing.toString('hex'),
        encryptionPublicKey: '11'.repeat(1216),
      });
      const amd = jest.fn(async () => ({
        reportData: hexToBytes(c.report_data),
        hostData: hexToBytes(
          '6d00cf01d35d97b0f842f5332daa76e58b4ecb353b85be06935ed204db5d9ad6',
        ),
        measurement: Buffer.alloc(48, 0x42),
      }));
      const input = {
        attestation,
        clientBinding: {
          nonce,
          ephemeralModel: c.model,
          ephemeralSigningAlgo: c.algorithm,
        },
        verifiers: { cpu: { amd } },
      };
      expect((await verifyModelAttestation(input)).modelKeyId).toBe(c.pin);
      await expect(
        verifyModelAttestation({
          ...input,
          attestation: {
            ...attestation,
            encryptionPublicKey: '00'.repeat(1216),
          },
        }),
      ).rejects.toMatchObject({
        failure: { code: 'binding.model_public_key_mismatch' },
      });
      expect(amd).toHaveBeenCalledTimes(2);
    });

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

test('only uniform collateral failures are retryable before inference', async () => {
  const signing = new Uint8Array(1952);
  const unavailable = new VerificationError({
    code: 'quote.collateral_unavailable',
    retryable: true,
  });
  const rejected = new Error('quote policy rejected');
  const fetch = jest.fn(async (input: RequestInfo | URL) => {
    const url = new URL(input instanceof Request ? input.url : input);
    return Response.json({
      model_attestations: Array.from({ length: 2 }, () => ({
        signing_algo: 'ml-dsa-65',
        model_name: cases[0].model,
        request_nonce: url.searchParams.get('nonce'),
        key_mode: 'ephemeral',
        signing_address: bytesToHex(sha512(signing)),
        signing_public_key: bytesToHex(signing),
        encryption_public_key: bytesToHex(new Uint8Array(1216)),
      })),
    });
  });

  const request = (...failures: Error[]) =>
    exchange(
      {
        baseUrl: 'https://example.test',
        apiKey: '',
        algorithm: 'ml-dsa-65',
        fetch,
        verifyQuote: async () => {
          throw failures.shift();
        },
      },
      '/v1/embeddings',
      { model: cases[0].model },
    );

  await expect(request(unavailable, unavailable)).rejects.toBe(unavailable);
  for (const failures of [
    [rejected, unavailable],
    [unavailable, rejected],
  ]) {
    await expect(request(...failures)).rejects.toMatchObject({
      failure: { code: 'binding.model_public_key_mismatch' },
      cause: rejected,
      retryable: false,
    });
  }
  expect(fetch).toHaveBeenCalledTimes(3);
});

for (const c of JSON.parse(
  readFileSync(
    resolve(__dirname, '../../test-fixtures/pq-gateway.json'),
    'utf8',
  ),
)) {
  function gatewayEvidence() {
    const report = decodeGatewayAttestationReport({
      gateway_attestation: {
        ...c.report,
        report_data: c.report_data,
        intel_quote: 'aa',
        event_log: createModelAttestation().eventLog,
        info: { tcb_info: { app_compose: appCompose } },
      },
    });
    return {
      attestation: report,
      clientBinding: { nonce: c.nonce, spkiFingerprint: c.tls ?? undefined },
      verifiers: {
        cpu: {
          intel: async () => ({
            ...createModelQuote(),
            reportData: hexToBytes(c.report_data),
          }),
        },
      },
    };
  }

  test(`embedding uses the ML-DSA Gateway receipt header (${c.algorithm})`, async () => {
    const { attestation, clientBinding, verifiers } = gatewayEvidence();
    jest
      .spyOn(AttestationClient.prototype, 'fetchGatewayAttestation')
      .mockResolvedValue({ attestation, clientBinding });
    const client = new InferenceClient({
      apiKey: 'test',
      baseUrl: 'https://example.test/v1',
      signingAlgo: c.algorithm,
      gatewayVerification: { verifiers },
    });
    const model = 'test-model';
    const headers = { 'Inference-Id': 'gateway-id' };
    jest
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(Response.json({ data: [null] }, { headers }))
      .mockResolvedValueOnce(
        Response.json(
          {
            id: 'body-id',
            data: [{ embedding: 'AACAPw==', object: 'embedding', index: 0 }],
          },
          { headers },
        ),
      );
    try {
      const send = () => client.embeddings.create({ model, input: ['hello'] });
      await expect(send()).rejects.toMatchObject({
        failure: { code: 'api.invalid_response' },
      });
      const result = await send();
      expect(result.id).toBe('gateway-id');
      await expect(client.verifyResponse('body-id')).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });
    } finally {
      jest.restoreAllMocks();
    }
  });

  test(`image uses the ML-DSA Gateway receipt header (${c.algorithm})`, async () => {
    const { attestation, clientBinding, verifiers } = gatewayEvidence();
    jest
      .spyOn(AttestationClient.prototype, 'fetchGatewayAttestation')
      .mockResolvedValue({ attestation, clientBinding });
    const client = new InferenceClient({
      apiKey: 'test',
      baseUrl: 'https://example.test/v1',
      signingAlgo: c.algorithm,
      gatewayVerification: { verifiers },
    });
    const model = 'test-model';
    const headers = { 'Inference-Id': 'gateway-id' };
    jest
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(Response.json({ data: [null] }, { headers }))
      .mockResolvedValueOnce(
        Response.json(
          { id: 'body-id', data: [{ url: 'https://example.test/image.png' }] },
          { headers },
        ),
      );
    try {
      const send = () => client.images.generate({ model, prompt: 'boat' });
      await expect(send()).rejects.toMatchObject({
        failure: { code: 'api.invalid_response' },
      });
      const result = await send();
      expect(result.id).toBe('gateway-id');
      await expect(client.verifyResponse('body-id')).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });
    } finally {
      jest.restoreAllMocks();
    }
  });

  test(`gateway receipt ${c.algorithm}`, async () => {
    const input = gatewayEvidence();
    const report = input.attestation;
    const attestation = await verifyGatewayAttestation(input);
    await expect(
      verifyGatewayAttestation({
        ...input,
        attestation: { ...report, signingPublicKey: '00' },
      }),
    ).rejects.toThrow();
    const signature = decodeCompletionSignature(c.receipt);
    const params = {
      responseId: 'id',
      requestBody: Uint8Array.of(1),
      responseBody: Uint8Array.of(2),
      attestation,
      signature,
    };
    verifyGatewayResponse(params);
    for (const responseId of [undefined, 'other'])
      expect(() => verifyGatewayResponse({ ...params, responseId })).toThrow();
    expect(() =>
      verifyGatewayResponse({ ...params, responseBody: Uint8Array.of(3) }),
    ).toThrow();
    expect(() =>
      verifyGatewayResponse({
        ...params,
        signature: { ...signature, kind: 'provider_tee' },
      }),
    ).toThrow();
    expect(() =>
      verifyGatewayResponse({
        ...params,
        signature: {
          ...signature,
          signature: '00'.repeat(signature.signature.length / 2),
        },
      }),
    ).toThrow();
  });
}

const pqVectors = JSON.parse(
  readFileSync(
    resolve(__dirname, '../../test-fixtures/pq-interop.json'),
    'utf8',
  ),
);

// The clear response frames depend only on the format.
const responseCases = [];
for (const profile of pqVectors) {
  for (const { stream, frames } of pqVectors) {
    responseCases.push({ profile, stream, frames });
  }
}

for (const { profile: v, stream, frames } of responseCases) {
  const modelKey = {
    signingAlgo: v.algorithm,
    publicKey: v.signing_key,
    encryptionPublicKey: v.public_key,
  };
  const raw = JSON.stringify({ model: v.model, stream }, null, 2);
  const request = () =>
    new Request(new URL(v.path, 'https://example.test'), {
      method: 'POST',
      headers: { 'x-client-pub-key': 'stale', 'x-encrypt-all-fields': 'true' },
      body: raw,
    });

  async function sealResponse(
    recipient: RecipientContext,
    requestNonce: Uint8Array,
    pin: Uint8Array,
  ) {
    // Seal the shared response frames for this request using the model's HPKE context.
    const salt = hexToBytes(v.salt);
    const infoFor = (label: string) =>
      Buffer.concat([
        Buffer.from(label),
        Uint8Array.of(0, pin[0]),
        requestNonce,
        salt,
      ]);
    const key = await recipient.Export(
      infoFor('nearai-e2ee-response-key-v4'),
      32,
    );
    const baseNonce = await recipient.Export(
      infoFor('nearai-e2ee-response-nonce-v4'),
      12,
    );
    const seal = (kind: number, seq: number) => {
      const nonce = Buffer.from(baseNonce);
      nonce.writeBigUInt64BE(nonce.readBigUInt64BE(4) ^ BigInt(seq), 4);
      const counter = Buffer.alloc(8);
      counter.writeBigUInt64BE(BigInt(seq));
      const aad = Buffer.concat([
        Buffer.from(E2EE_V4_RESPONSE_DOMAIN),
        pin,
        Uint8Array.of(0),
        requestNonce,
        Uint8Array.of(0),
        salt,
        Uint8Array.of(0),
        Buffer.from(v.path),
        Uint8Array.of(0, Number(stream), 0, kind, 0),
        counter,
        Uint8Array.of(Number(kind !== E2EE_V4_FRAME_KIND_STREAM_EVENT)),
      ]);
      const ciphertext = gcm(key, nonce, aad).encrypt(
        hexToBytes(frames[seq].frame),
      );
      return bytesToHex(salt) + bytesToHex(ciphertext);
    };
    if (!stream) {
      return JSON.stringify({
        encrypted_response: seal(E2EE_V4_FRAME_KIND_RESPONSE, 0),
      });
    }
    const event = { encrypted_event: seal(E2EE_V4_FRAME_KIND_STREAM_EVENT, 0) };
    const end = { encrypted_end: seal(E2EE_V4_FRAME_KIND_STREAM_END, 1) };
    return `data: ${JSON.stringify(event)}\n\ndata: ${JSON.stringify(end)}\n\ndata: [DONE]\n\n`;
  }

  async function modelReply(body: string, pin: string) {
    const suite = new CipherSuite(
      KEM_MLKEM768_X25519,
      KDF_HKDF_SHA256,
      AEAD_AES_256_GCM,
    );
    const { encrypted_request } = JSON.parse(body);
    const wire = hexToBytes(encrypted_request);
    const info = Buffer.concat([
      Buffer.from(E2EE_V4_REQUEST_DOMAIN),
      hexToBytes(pin),
      Buffer.from(`\0${v.path}\0${v.model}\0`),
      Buffer.of(Number(stream)),
    ]);
    const offset = v.enc.length / 2;
    const recipient = await suite.SetupRecipient(
      await suite.DeserializePrivateKey(hexToBytes(v.xwing_seed)),
      wire.slice(0, offset),
      { info },
    );
    const frame = decodeE2eeV4RequestFrame(
      await recipient.Open(wire.slice(offset), info),
    );

    const response = await sealResponse(
      recipient,
      frame.requestNonce,
      hexToBytes(pin),
    );
    return { frame, response, info };
  }

  test(`standalone v4 round-trips ${v.algorithm} (stream=${stream})`, async () => {
    const prepared = await prepareE2eeChatRequest({
      request: request(),
      modelKey,
    });
    const headers = prepared.request.headers;
    expect(headers.get('x-model-pub-key')).toBe(v.pin);
    expect(headers.get('x-signing-algo')).toBe(v.algorithm);
    expect(headers.get('x-key-mode')).toBe('ephemeral');
    expect(headers.get('x-encryption-version')).toBe('4');
    expect(headers.has('x-client-pub-key')).toBe(false);
    expect(headers.has('x-encrypt-all-fields')).toBe(false);
    expect(prepared.endpointPath).toBe(v.path);

    const {
      frame,
      response: reply,
      info,
    } = await modelReply(await prepared.request.text(), v.pin);
    if (stream === v.stream) expect(bytesToHex(info)).toBe(v.request_info);
    expect(frame.requestNonce).toEqual(prepared.requestNonce);
    expect(new TextDecoder().decode(frame.innerJsonBytes)).toBe(raw);

    if (stream) {
      const wire = reply.replace('data: [DONE]\n\n', '');
      const truncated = await prepared.decryptResponse(new Response(wire));
      await expect(truncated.text()).rejects.toMatchObject({
        failure: { code: 'e2ee.decryption_failed' },
      });
      const response = await prepared.decryptResponse(new Response(reply));
      const { records } = takeCompleteSseRecords(await response.text(), true);
      const data = records.map(({ value }) => getSseRecordData(value));
      expect(data).toHaveLength(2);
      expect(JSON.parse(data[0] ?? '')).toEqual({ id: 'r.1', delta: '金' });
      expect(data[1]).toBe('[DONE]');
    } else {
      const response = await prepared.decryptResponse(new Response(reply));
      expect(await response.json()).toEqual({ id: 'r.1', result: 'ok' });
    }

    const error = new Response(null, { status: 409 });
    await expect(prepared.decryptResponse(error)).resolves.toBe(error);
    const other = await prepareE2eeChatRequest({
      request: request(),
      modelKey,
    });
    const unrelated = await other.decryptResponse(new Response(reply));
    await expect(unrelated.text()).rejects.toBeInstanceOf(VerificationError);
  });

  function createPqService() {
    const gateway = createTestGateway();
    const signer = v.algorithm === 'ml-dsa-65' ? ml_dsa65 : ml_dsa87;
    const { publicKey, secretKey } = signer.keygen();
    const address = bytesToHex(sha512(publicKey));
    const encryption = hexToBytes(v.public_key);
    const pin = modelKeyPin({
      algorithm: v.algorithm,
      model: v.model,
      encryption,
      signing: publicKey,
    });
    const model = Buffer.from(v.model);
    const length = Buffer.alloc(4);
    length.writeUInt32BE(model.length);
    const calls = { modelRequests: 0, lookups: 0, posts: 0, text: '' };

    function report(nonce: string) {
      const reportData = sha512(
        Buffer.concat([
          Buffer.from(`nearai-ephemeral-xwing-${v.algorithm}-model-key-v1\0`),
          encryption,
          publicKey,
          length,
          model,
          Buffer.of(0),
          Buffer.from(nonce, 'hex'),
        ]),
      );
      return Response.json({
        model_attestations: [
          {
            request_nonce: nonce,
            model_name: v.model,
            key_mode: 'ephemeral',
            signing_algo: v.algorithm,
            signing_address: address,
            signing_public_key: bytesToHex(publicKey),
            encryption_public_key: v.public_key,
            intel_quote: bytesToHex(reportData),
            report_data: bytesToHex(reportData),
            event_log: eventLog,
            info: { tcb_info: { app_compose: appCompose } },
          },
        ],
      });
    }

    async function handle(input: RequestInfo | URL, init?: RequestInit) {
      const request = new Request(input, init);
      const url = new URL(request.url);
      if (url.pathname === '/v1/attestation/report') {
        if (!url.searchParams.has('model')) return gateway.fetch(request);
        calls.modelRequests++;
        const nonce = url.searchParams.get('nonce') ?? '';
        return report(nonce);
      }
      if (url.pathname === '/v1/signature/r.1') {
        calls.lookups++;
        return Response.json({
          signing_algo: v.algorithm,
          signing_address: address,
          signature_kind: 'provider_tee',
          text: calls.text,
          signature: bytesToHex(
            signer.sign(Buffer.from(calls.text), secretKey),
          ),
        });
      }
      expect(url.pathname).toBe(v.path);
      expect(request.headers.get('x-model-pub-key')).toBe(pin);
      calls.posts++;
      const body = await request.text();
      const { frame, response } = await modelReply(body, pin);
      if (stream && calls.posts === 1)
        return new Response(response.replace('data: [DONE]\n\n', ''));
      calls.text = modelReceiptText(
        v.algorithm,
        address,
        pin,
        frame.requestNonce,
        v.path,
        v.model,
        stream,
        Buffer.from(body),
        sha512(Buffer.from(response)),
      );
      return new Response(response);
    }

    return { gateway, pin, calls, handle };
  }

  test(`client verifies ${v.algorithm} receipts only after completion and rechecks Golden (stream=${stream})`, async () => {
    const { gateway, pin, calls, handle } = createPqService();
    let revoked = false;
    const client = new GoldenTestClient({
      ...inferenceClientOptions(gateway),
      e2eeVersion: 4,
      signingAlgo: v.algorithm,
      modelVerification: {
        verifiers: {
          cpu: {
            intel: async (quote) =>
              createModelQuote({ reportData: Buffer.from(quote, 'hex') }),
          },
        },
      },
      goldenMeasurements: ({ models }) => {
        expect(models[0].modelKeyId).toBe(pin);
        if (revoked) throw new Error('revoked deployment');
        const report = { boot: 'verified', mrKms: 'verified' } as const;
        return {
          schemaVersion: 1,
          digest: 'ab'.repeat(32),
          publishedAt: '2025-02-01T00:00:00Z',
          gateway: report,
          models: [report],
        };
      },
    });
    const send = async () =>
      (
        await client.fetch(new URL(v.path, baseUrl), {
          method: 'POST',
          body: raw,
        })
      ).text();
    const service = jest.spyOn(globalThis, 'fetch').mockImplementation(handle);
    try {
      await client.verify(v.model);
      if (stream) {
        await expect(send()).rejects.toMatchObject({
          failure: { code: 'e2ee.decryption_failed' },
        });
        await expect(client.verifyResponse('r.1')).rejects.toMatchObject({
          failure: { code: 'api.completion_not_found' },
        });
        expect(calls.lookups).toBe(0);
      }
      await send();
      const result = await client.verifyResponse('r.1');
      expect(result).toMatchObject({
        signature: { signedText: calls.text },
        attestations: [{ modelKeyId: pin }],
      });
      expect(calls.lookups).toBe(1);
      revoked = true;
      await expect(send()).rejects.toThrow('revoked deployment');
      expect(calls.modelRequests).toBe(1);
      expect(calls.posts).toBe(stream ? 2 : 1);
    } finally {
      service.mockRestore();
    }
  });
}

for (const v of pqVectors) {
  const modelKey = {
    signingAlgo: v.algorithm,
    publicKey: v.signing_key,
    encryptionPublicKey: v.public_key,
  };
  test(`standalone ${v.algorithm} supports non-chat v4 and rejects incomplete keys and v3`, async () => {
    const embedding = () =>
      new Request('https://example.test/v1/embeddings', {
        method: 'POST',
        body: JSON.stringify({ model: v.model }),
      });
    const prepared = await prepareE2eeV4Request({
      request: embedding(),
      modelKey,
      keyMode: 'ephemeral',
    });
    expect(prepared.endpointPath).toBe('/v1/embeddings');
    expect(prepared.request.headers.get('x-model-pub-key')).toBe(v.pin);
    expect(await prepared.request.json()).not.toHaveProperty('stream');

    await expect(
      prepareE2eeChatRequest({
        request: new Request(new URL(v.path, baseUrl), {
          method: 'POST',
          body: JSON.stringify({ model: v.model }),
        }),
        modelKey,
        version: 3,
      }),
    ).rejects.toBeInstanceOf(ApiError);
    await expect(
      prepareE2eeV4Request({
        request: embedding(),
        modelKey: {
          ...modelKey,
          encryptionPublicKey: undefined,
        } as unknown as E2eeModelKey,
      }),
    ).rejects.toBeInstanceOf(ApiError);
    for (const key of [
      { ...modelKey, publicKey: v.public_key },
      { ...modelKey, encryptionPublicKey: v.signing_key },
    ]) {
      await expect(
        prepareE2eeV4Request({ request: embedding(), modelKey: key }),
      ).rejects.toMatchObject({
        failure: { code: 'binding.model_public_key_mismatch' },
      });
    }
  });

  const envelope = readFileSync(
    resolve(__dirname, '../../test-fixtures/turin-with-chain.scale'),
  ).toString('hex');
  const snpReport = (nonce: string | null, proof = envelope) => ({
    model_name: v.model,
    key_mode: 'ephemeral',
    request_nonce: nonce,
    signing_algo: v.algorithm,
    signing_address: v.receipt.signing_address,
    signing_public_key: v.signing_key,
    encryption_public_key: v.public_key,
    info: { tcb_info: { app_compose: '{}' } },
    intel_quote: proof === envelope ? '' : 'aa',
    event_log: [],
    dstack_attestation: proof,
  });

  test.each(['only', 'first', 'last'] as const)(
    `signing address mismatch takes priority for ${v.algorithm} (%s)`,
    async (order) => {
      const collateral = jest
        .spyOn(globalThis, 'fetch')
        .mockRejectedValue(new TypeError('offline'));
      const fetch = jest.fn(async (input: RequestInfo | URL) => {
        const url = new URL(input instanceof Request ? input.url : input);
        const report = snpReport(url.searchParams.get('nonce'));
        const mismatch = { ...report, signing_address: '00'.repeat(64) };
        const reports = [mismatch];
        if (order === 'first') reports.push(report);
        if (order === 'last') reports.unshift(report);
        return Response.json({ model_attestations: reports });
      });

      try {
        await expect(
          exchange(
            {
              algorithm: v.algorithm,
              baseUrl: 'https://example.test',
              apiKey: '',
              fetch,
            },
            '/v1/chat/completions',
            { model: v.model },
          ),
        ).rejects.toMatchObject({
          failure: { code: 'binding.model_public_key_mismatch' },
          retryable: false,
        });
        expect(fetch).toHaveBeenCalledTimes(1);
        expect(collateral).toHaveBeenCalledTimes(order === 'only' ? 0 : 1);
      } finally {
        collateral.mockRestore();
      }
    },
  );

  test(`SNP model policy for ${v.algorithm}`, async () => {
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
          model_attestations: [snpReport(url.searchParams.get('nonce'), proof)],
        });
      });
      const request = exchange(
        {
          algorithm: v.algorithm,
          baseUrl: 'https://example.test',
          apiKey: '',
          fetch,
          policy: { acceptedTcbStatuses: [] },
          verifiers: { cpu: { intel: tdxQuote } },
        },
        '/v1/chat/completions',
        { model: v.model },
      );

      await expect(request).rejects.toMatchObject({
        failure: { code: 'binding.model_public_key_mismatch' },
        cause: { failure: { code: expected } },
      });
      expect(tdxQuote).not.toHaveBeenCalled();
      expect(fetch).toHaveBeenCalledTimes(1);
    }
  });

  test(`malformed model evidence is an API error for ${v.algorithm}`, async () => {
    for (const body of ['{', Uint8Array.of(255)]) {
      const fetch = jest.fn(async () => new Response(body));
      await expect(
        exchange(
          {
            algorithm: v.algorithm,
            baseUrl: 'https://example.test/v1/',
            apiKey: '',
            fetch,
          },
          '/v1/chat/completions',
          { model: v.model },
        ),
      ).rejects.toMatchObject({
        failure: {
          code: 'api.invalid_json',
          details: { resource: 'model_attestation' },
        },
      });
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
    let offline = false;
    const random = jest.spyOn(Math, 'random').mockReturnValue(0.99);
    const rejected = hexToBytes(v.signing_key);
    rejected[0] ^= 2;
    const checked: string[] = [];
    const alternate = hexToBytes(v.signing_key);
    alternate[0] ^= 1;
    const fetch = async (input: RequestInfo | URL, _init?: RequestInit) => {
      if (input instanceof Request && input.method === 'POST') {
        expect(input.headers.get('Idempotency-Key')).toBe('per-request');
        if (offline) {
          offline = false;
          throw new TypeError('fetch failed');
        }
        const [status, code] = failures[pins.length];
        pins.push(input.headers.get('X-Model-Pub-Key') ?? '');
        return Response.json(
          { error: { code } },
          { status, headers: { 'retry-after-ms': '0' } },
        );
      }
      const url = new URL(input instanceof Request ? input.url : input);
      const nonce = url.searchParams.get('nonce') ?? '';
      challenges.add(nonce);
      const reports = [hexToBytes(v.signing_key), rejected, alternate].map(
        (key) => ({
          model_name: 'm',
          key_mode: 'ephemeral',
          signing_algo: v.algorithm,
          signing_address: bytesToHex(sha512(key)),
          signing_public_key: bytesToHex(key),
          encryption_public_key: v.public_key,
          request_nonce: nonce,
        }),
      );
      reports.unshift({ ...reports[0], signing_address: '00'.repeat(64) });
      return Response.json({ model_attestations: reports });
    };
    let override: typeof fetch | undefined;
    const request = (owner: object) =>
      exchange(
        {
          algorithm: v.algorithm,
          baseUrl: 'https://example.test',
          apiKey: '',
          fetch: override ?? fetch,
          requestHeaders: new Headers({ 'Idempotency-Key': 'per-request' }),
          verifyQuote: async (report, nonce) => {
            const key = String(report.signing_public_key);
            checked.push(key);
            if (key === bytesToHex(rejected)) throw new Error('rejected quote');
            return sha512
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
              .digest();
          },
        },
        '/v1/embeddings',
        { model: 'm' },
        owner,
      );
    const owner = {};
    for (const [index, [status]] of failures.entries()) {
      await expect(request(owner)).rejects.toMatchObject({
        failure: { code: 'api.http_status', details: { status } },
      });
      expect(pins).toHaveLength(index + 1);
      if (index === 0) {
        expect(checked).toEqual([
          v.signing_key,
          bytesToHex(rejected),
          bytesToHex(alternate),
        ]);
      }
    }

    expect(random).toHaveBeenCalled();
    const first = pins[0];
    const second = pins[3];
    expect(first).not.toBe(second);
    expect(pins).toEqual([first, first, first, second, first, second]);
    expect(challenges.size).toBe(2);

    pins.length = 0;
    offline = true;
    const retryOwner = {};
    const attempt = async () => {
      await request(retryOwner);
      throw new Error('Expected a failed inference request');
    };
    await expect(
      retryInference(4, new AbortController().signal, attempt),
    ).rejects.toMatchObject({ failure: { details: { status: 429 } } });
    expect(pins).toEqual([first, first, first]);

    // Two cold lookups select the same key. Only the later POST rejects it.
    const cold = {};
    pins.length = 0;
    const racing = async (input: RequestInfo | URL, init?: RequestInit) => {
      if (!(input instanceof Request) || input.method !== 'POST')
        return fetch(input, init);
      pins.push(input.headers.get('X-Model-Pub-Key') ?? '');
      const stale = pins.length === 2;
      return Response.json(
        { error: { code: stale ? 'stale_model_key' : 'other' } },
        { status: stale ? 409 : 503 },
      );
    };
    override = racing;
    const firstTwo = await Promise.allSettled([request(cold), request(cold)]);
    expect(firstTwo.map((r) => r.status)).toEqual(['rejected', 'rejected']);
    await expect(request(cold)).rejects.toMatchObject({
      failure: { code: 'api.http_status' },
    });
    expect(pins).toEqual([first, first, second]);
    random.mockRestore();
  });

  test(`fresh and cached challenge ${v.algorithm}`, async () => {
    let challenge = '';
    let posts = 0;
    let gets = 0;
    const fetch = async (input: RequestInfo | URL, _init?: RequestInit) => {
      if (input instanceof Request && input.method === 'POST') {
        expect(new URL(input.url).pathname).toBe('/tenant/v1/embeddings');
        posts++;
        return new Response(null, { status: 503 });
      }
      const url = new URL(input instanceof Request ? input.url : input);
      expect(url.pathname).toBe('/tenant/v1/attestation/report');
      challenge = url.searchParams.get('nonce') ?? '';
      gets++;
      return Response.json({
        model_attestations: [
          {
            model_name: 'm',
            key_mode: 'ephemeral',
            signing_algo: v.algorithm,
            signing_address: v.receipt.signing_address,
            signing_public_key: v.signing_key,
            encryption_public_key: v.public_key,
            request_nonce: gets === 1 ? '00'.repeat(32) : challenge,
          },
        ],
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
      baseUrl: 'https://example.test/tenant/v1/',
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
    const request = (signal?: AbortSignal) =>
      exchange(
        { ...options, signal, verifiers: client.verifiers('m') },
        '/v1/embeddings',
        { model: 'm' },
        client,
      );
    expect(client.verifiers('m')).not.toBe(client.verifiers('other'));

    await expect(request()).rejects.toMatchObject({
      failure: { code: 'binding.model_public_key_mismatch' },
    });
    expect(verifyQuote).not.toHaveBeenCalled();
    expect(posts).toBe(0);

    await Promise.all(
      [request(), request()].map((operation) =>
        expect(operation).rejects.toMatchObject({
          failure: { code: 'api.http_status', details: { status: 503 } },
        }),
      ),
    );
    verifyQuote.mockImplementationOnce(async (_report, nonce) => {
      expect(bytesToHex(nonce)).toBe(challenge);
      throw new Error('GPU challenge mismatch');
    });
    await expect(request()).rejects.toMatchObject({
      cause: { message: 'GPU challenge mismatch' },
    });
    expect([gets, posts]).toEqual([2, 2]);

    let started!: () => void;
    let release!: () => void;
    const active = new Promise<void>((resolve) => {
      started = resolve;
    });
    const blocked = new Promise<void>((resolve) => {
      release = resolve;
    });
    verifyQuote.mockImplementationOnce(async () => {
      started();
      await blocked;
      throw new Error('cancelled verifier');
    });
    const controller = new AbortController();
    const pending = request(controller.signal);
    await active;
    controller.abort();
    try {
      await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
      expect(posts).toBe(2);
      await expect(request()).rejects.toMatchObject({
        failure: { code: 'api.http_status', details: { status: 503 } },
      });
      expect(posts).toBe(3);
    } finally {
      release();
    }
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
    ).rejects.toMatchObject({ failure: { code: 'signature.invalid' } });
    const hinted = jest
      .fn(async () => Response.json(receipt))
      .mockImplementationOnce(async () => {
        const response = await interrupted();
        response.headers.set('x-should-retry', 'false');
        return response;
      });
    const client = new InferenceClient({
      signingAlgo: v.algorithm,
      e2ee: true,
    });
    const signer = { signingAlgo: v.algorithm, signingAddress: record.address };
    const attestation = {
      signer,
      signingPublicKey: record.publicKey,
      modelKeyId: v.pin,
    } as Parameters<typeof verifyModelResponse>[0]['attestation'];
    client['retainVerification'](record.id, 0, Promise.resolve(), async () => {
      const valid = await lookupPQReceipt(hinted, record);
      return {
        id: record.id,
        completionId: record.id,
        signatureKind: 'provider_tee',
        signature: {
          kind: 'provider_tee',
          signer,
          signedText: record.text,
          signature: String(valid.signature),
        },
        attestation,
        attestations: [attestation],
      };
    });
    await expect(client.verifyResponse(record.id)).rejects.toMatchObject({
      failure: { code: 'api.completion_signature_unavailable' },
    });
    expect(hinted).toHaveBeenCalledTimes(1);
    await expect(client.verifyResponse(record.id)).resolves.toMatchObject({
      id: record.id,
    });
    expect(hinted).toHaveBeenCalledTimes(2);
    client.clearResponseCache();

    const recover = jest
      .fn(interrupted)
      .mockImplementationOnce(interrupted)
      .mockImplementationOnce(async () => Response.json(receipt));
    await expect(lookupPQReceipt(recover, record)).resolves.toEqual(receipt);
    expect(recover).toHaveBeenCalledTimes(2);

    const root = 'https://example.test/tenant/v1/';
    await lookupPQReceipt(async (route) => {
      const url = new URL(route, root);
      expect(url.pathname).toBe('/tenant/v1/signature/r.1');
      expect(url.searchParams.get('signing_algo')).toBe(v.algorithm);
      return Response.json(receipt);
    }, record);

    const denied = jest.fn(async () => {
      throw new ApiError({
        code: 'api.http_status',
        details: { resource: 'completion_signature', status: 403 },
        retryable: false,
      });
    });
    await expect(lookupPQReceipt(denied, record)).rejects.toMatchObject({
      failure: { code: 'api.http_status', details: { status: 403 } },
    });
    expect(denied).toHaveBeenCalledTimes(1);

    for (const status of [200, 429]) {
      const stop = jest.fn(async () =>
        Response.json(
          { status: 'unavailable' },
          { status, headers: { 'x-should-retry': 'false' } },
        ),
      );
      const failure =
        status === 429
          ? { code: 'api.http_status', details: { status } }
          : { code: 'api.completion_signature_unavailable' };
      await expect(lookupPQReceipt(stop, record)).rejects.toMatchObject({
        failure,
      });
      expect(stop).toHaveBeenCalledTimes(1);
    }

    const mismatch = new VerificationError({
      code: 'binding.spki_fingerprint_mismatch',
    });
    const unpinned = jest.fn(async () => {
      throw mismatch;
    });
    await expect(lookupPQReceipt(unpinned, record)).rejects.toBe(mismatch);
    expect(unpinned).toHaveBeenCalledTimes(1);

    const unavailable = jest.fn(interrupted);
    await expect(lookupPQReceipt(unavailable, record)).rejects.toMatchObject({
      failure: { code: 'api.completion_signature_unavailable' },
    });
    expect(unavailable).toHaveBeenCalledTimes(3);

    for (const body of ['{', Uint8Array.of(255)]) {
      const malformed = jest.fn(async () => new Response(body));
      await expect(lookupPQReceipt(malformed, record)).rejects.toMatchObject({
        failure: { code: 'signature.invalid' },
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
    const signer = { signingAlgo: v.algorithm, signingAddress: record.address };
    const params = {
      endpointPath: v.path,
      requestNonce: hexToBytes(v.request_frame).slice(9, 25),
      requestBody: new TextEncoder().encode(v.request),
      responseBody: new TextEncoder().encode(v.response),
      signature: {
        signer,
        kind: 'provider_tee' as const,
        signedText: record.text,
        signature: v.receipt.signature,
      },
      attestation: {
        signer,
        modelKeyId: v.pin,
        signingPublicKey: v.signing_key,
        report: { modelName: v.model },
      } as Parameters<typeof verifyModelResponse>[0]['attestation'],
    };
    verifyModelResponse(params);
    for (const changed of [
      { requestNonce: undefined },
      { requestNonce: new Uint8Array(16) },
      { endpointPath: '/v1/embeddings' as const },
      { responseBody: new Uint8Array() },
    ]) {
      expect(() => verifyModelResponse({ ...params, ...changed })).toThrow();
    }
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
  ).rejects.toMatchObject({ failure: { code: 'api.invalid_response' } });
  expect(fetch).toHaveBeenCalledTimes(1);
  expect(cancel).toHaveBeenCalledTimes(1);
});

test.each(['ml-dsa-65', 'ml-dsa-87'] as const)(
  'allows plaintext and rejects E2EE v3 with %s',
  (signingAlgo) => {
    expect(() => new InferenceClient({ signingAlgo })).not.toThrow();
    expect(
      () => new InferenceClient({ signingAlgo, e2ee: true, e2eeVersion: 3 }),
    ).toThrow();
  },
);

test('reserves an ID across concurrent streams and rejects stale generations', () => {
  class Client extends InferenceClient {
    reserve() {
      return this.reserveResponseId('id', this.responseCacheGeneration);
    }
  }
  const client = new Client({ signingAlgo: 'ml-dsa-65', e2ee: true });
  const duplicate = expect.objectContaining({
    failure: expect.objectContaining({ code: 'api.duplicate_completion_id' }),
  });
  const release = client.reserve();
  expect(() => client.reserve()).toThrow(duplicate);
  client.clearResponseCache();
  const next = client.reserve();
  release();
  expect(() => client.reserve()).toThrow(duplicate);
  next();
  client.reserve()();
});

test.each(['{', '{}', '{"model":""}'])(
  'rejects malformed encrypted requests before attestation (%s)',
  async (body) => {
    const client = new InferenceClient({
      baseUrl: 'https://example.test/v1',
      signingAlgo: 'ml-dsa-65',
      e2ee: true,
    });
    await expect(
      client.fetch('https://example.test/v1/embeddings', {
        method: 'POST',
        body,
      }),
    ).rejects.toMatchObject({ failure: { code: 'api.invalid_input' } });
  },
);

test('PQ SSE skips comments and rejects an error event even on the final marker', () => {
  const records = JSON.parse(
    readFileSync(resolve(__dirname, '../../test-fixtures/pq-sse.json'), 'utf8'),
  );
  expect(pqStreamData(records.keepalive)).toBe('');
  expect(pqStreamData(records.done)).toBe('[DONE]');
  for (const record of [records.errorDone, records.errorOnly]) {
    expect(() => pqStreamData(record)).toThrow(VerificationError);
  }
});

test('the browser client rejects a runtime request for TLS pinning', () => {
  const options = {
    e2ee: true,
    signingAlgo: 'ml-dsa-65',
    gatewayVerification: { includeSpkiFingerprint: true },
  };
  // JavaScript callers can supply Node settings to the browser entry.
  expect(
    () =>
      new InferenceClient(
        options as unknown as ConstructorParameters<typeof InferenceClient>[0],
      ),
  ).toThrow(ApiError);
});

test('cancelling a queued model check leaves the active check and next caller independent', async () => {
  let release!: () => void;
  let ready!: () => void;
  const started = new Promise<void>((resolve) => {
    ready = resolve;
  });
  const pending = new Promise<void>((resolve) => {
    release = resolve;
  });
  const fetch = jest.fn(async () => {
    ready();
    await pending;
    return new Response(null, { status: 503 });
  });
  const owner = {};
  const call = (signal?: AbortSignal) =>
    exchange(
      {
        baseUrl: 'https://example.test/v1/',
        apiKey: '',
        algorithm: 'ml-dsa-65',
        fetch,
        signal,
      },
      '/v1/chat/completions',
      { model: 'm' },
      owner,
    );
  const active = call();
  await started;
  const controller = new AbortController();
  const waiting = call(controller.signal);
  const next = call();
  controller.abort();
  await expect(waiting).rejects.toMatchObject({ name: 'AbortError' });
  expect(fetch).toHaveBeenCalledTimes(1);
  release();
  await expect(active).rejects.toThrow(ApiError);
  await expect(next).rejects.toThrow(ApiError);
  expect(fetch).toHaveBeenCalledTimes(2);
});
