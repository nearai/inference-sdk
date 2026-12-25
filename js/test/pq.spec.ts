import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { sha512 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { KEM_MLKEM768_X25519 } from '@panva/hpke-noble';
import { AEAD_AES_256_GCM, CipherSuite, KDF_HKDF_SHA256 } from 'hpke';
import {
  type PqModelBinding,
  verifyPqModelBinding,
} from '../src/attestation/pq-model';
import {
  decodeCompletionSignature,
  decodeGatewayAttestationReport,
} from '../src/boundaries/cloud-api';
import {
  ApiError,
  InferenceClient,
  type ModelKey,
  prepareE2eeChatRequest,
  prepareE2eeV4Request,
  VerificationError,
  verifyGatewayAttestation,
  verifyGatewayResponse,
  verifyModelAttestation,
  verifyModelResponse,
} from '../src/browser';
import { decodeE2eeV4RequestFrame } from '../src/encryption/v4/frames';
import {
  appCompose,
  createModelAttestation,
  createModelQuote,
} from './fixtures';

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
    const input: PqModelBinding = {
      algorithm: c.algorithm,
      model: c.model,
      encryption: new Uint8Array(1216).fill(0x11),
      signing: new Uint8Array(c.signing_size).fill(0x22),
      nonce: new Uint8Array(32).fill(0x33),
      tls: c.tls ? new Uint8Array(32).fill(0x44) : undefined,
      reportData: hexToBytes(c.report_data),
    };
    expect(verifyPqModelBinding(input)).toBe(c.pin);
    for (const changed of [
      { nonce: new Uint8Array(32) },
      { signing: input.signing.slice(1) },
      { encryption: new Uint8Array(1216) },
      { model: 'other' },
      {
        algorithm: c.algorithm === 'ml-dsa-65' ? 'ml-dsa-87' : 'ml-dsa-65',
      } as const,
    ]) {
      expect(() => verifyPqModelBinding({ ...input, ...changed })).toThrow();
    }
  });
}

for (const c of JSON.parse(
  readFileSync(
    resolve(__dirname, '../../test-fixtures/pq-gateway.json'),
    'utf8',
  ),
)) {
  test(`gateway receipt ${c.algorithm}`, async () => {
    const report = decodeGatewayAttestationReport({
      gateway_attestation: {
        ...c.report,
        report_data: c.report_data,
        intel_quote: 'aa',
        event_log: createModelAttestation().eventLog,
        info: { tcb_info: { app_compose: appCompose } },
      },
    });
    const input = {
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

for (const v of JSON.parse(
  readFileSync(
    resolve(__dirname, '../../test-fixtures/pq-interop.json'),
    'utf8',
  ),
)) {
  const modelKey = {
    signingAlgo: v.algorithm,
    publicKey: v.signing_key,
    encryptionPublicKey: v.public_key,
  };
  const raw = JSON.stringify({ model: v.model, stream: v.stream }, null, 2);
  const request = () =>
    new Request(new URL(v.path, 'https://example.test'), {
      method: 'POST',
      headers: { 'x-client-pub-key': 'stale', 'x-encrypt-all-fields': 'true' },
      body: raw,
    });

  test(`standalone v4 prepares an interoperable ${v.algorithm} request`, async () => {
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

    const suite = new CipherSuite(
      KEM_MLKEM768_X25519,
      KDF_HKDF_SHA256,
      AEAD_AES_256_GCM,
    );
    const { encrypted_request } = await prepared.request.json();
    const wire = hexToBytes(encrypted_request);
    const info = hexToBytes(v.request_info);
    const offset = v.enc.length / 2;
    const recipient = await suite.SetupRecipient(
      await suite.DeserializePrivateKey(hexToBytes(v.xwing_seed)),
      wire.slice(0, offset),
      { info },
    );
    const frame = decodeE2eeV4RequestFrame(
      await recipient.Open(wire.slice(offset), info),
    );
    expect(frame.requestNonce).toEqual(prepared.requestNonce);
    expect(new TextDecoder().decode(frame.innerJsonBytes)).toBe(raw);

    const error = new Response(null, { status: 409 });
    await expect(prepared.decryptResponse(error)).resolves.toBe(error);
    const unrelated = new Response(v.response, {
      headers: {
        'content-type': v.stream ? 'text/event-stream' : 'application/json',
      },
    });
    await expect(
      prepared.decryptResponse(unrelated).then((response) => response.text()),
    ).rejects.toBeInstanceOf(VerificationError);
  });

  test(`standalone ${v.algorithm} supports non-chat v4 and rejects incomplete keys and v3`, async () => {
    const embedding = () =>
      new Request('https://example.test/v1/embeddings', {
        method: 'POST',
        body: JSON.stringify({ model: v.model }),
      });
    for (const endpoint of ['completions', 'embeddings?mode=test']) {
      const unsupported = new Request(`https://example.test/v1/${endpoint}`, {
        method: 'POST',
        body: JSON.stringify({ model: v.model }),
      });
      await expect(
        prepareE2eeV4Request({ request: unsupported, modelKey }),
      ).rejects.toMatchObject({ failure: { code: 'api.invalid_input' } });
    }
    const prepared = await prepareE2eeV4Request({
      request: embedding(),
      modelKey,
      keyMode: 'ephemeral',
    });
    expect(prepared.endpointPath).toBe('/v1/embeddings');
    expect(prepared.request.headers.get('x-model-pub-key')).toBe(v.pin);
    expect(await prepared.request.json()).not.toHaveProperty('stream');

    await expect(
      prepareE2eeChatRequest({ request: request(), modelKey, version: 3 }),
    ).rejects.toBeInstanceOf(ApiError);
    await expect(
      prepareE2eeV4Request({
        request: embedding(),
        modelKey: {
          ...modelKey,
          encryptionPublicKey: undefined,
        } as unknown as ModelKey,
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

  test(`exact ML-DSA transcript ${v.algorithm}`, () => {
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
  });
}

test.each(['ml-dsa-65', 'ml-dsa-87'] as const)(
  'allows plaintext and rejects E2EE v3 with %s',
  (signingAlgo) => {
    expect(() => new InferenceClient({ signingAlgo })).not.toThrow();
    expect(
      () => new InferenceClient({ signingAlgo, e2ee: true, e2eeVersion: 3 }),
    ).toThrow();
  },
);
