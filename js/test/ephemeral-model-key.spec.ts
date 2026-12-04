import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import fixture from '../../test-fixtures/ephemeral-model-key.json';
import { verifyEphemeralModelReportData } from '../src/core/attestation-model';
import { prepareE2eeV4Request } from '../src/core/e2ee-request';
import { InferenceClient } from '../src/core/inference-client';
import {
  createTestGateway,
  inferenceClientOptions,
  model,
} from './inference-client-fixtures';

test('ephemeral evidence authenticates the selected model, signer and nonce', async () => {
  const evidence = Buffer.from(fixture.report_data, 'hex');

  await expect(
    verifyEphemeralModelReportData(
      evidence,
      fixture.nonce,
      fixture.signer,
      fixture.model,
    ),
  ).resolves.toBeUndefined();

  const kmsEvidence = Buffer.from(fixture.signer + fixture.nonce, 'hex');
  for (const [report, nonce, key, model] of [
    [evidence, fixture.nonce, fixture.signer, 'different-model'],
    [evidence, fixture.nonce, '11'.repeat(32), fixture.model],
    [evidence, '11'.repeat(32), fixture.signer, fixture.model],
    [kmsEvidence, fixture.nonce, fixture.signer, fixture.model],
  ] as const) {
    await expect(
      verifyEphemeralModelReportData(report, nonce, key, model),
    ).rejects.toThrow();
  }
});

test('the verified client requires E2EE v4 for ephemeral keys', () => {
  expect(
    () =>
      new InferenceClient({
        e2ee: true,
        e2eeVersion: 3,
        modelKeyMode: 'ephemeral',
      }),
  ).toThrow();
  expect(
    () =>
      new InferenceClient({
        e2ee: true,
        e2eeVersion: 4,
        signingAlgo: 'ecdsa',
        modelKeyMode: 'ephemeral',
      }),
  ).not.toThrow();
  expect(
    () =>
      new InferenceClient({
        e2ee: true,
        modelKeyMode: 'ephemeral',
      }),
  ).not.toThrow();
});

test.each([
  ['ecdsa', '/v1/embeddings'],
  ['ed25519', '/v1/embeddings'],
] as const)(
  'rejects ephemeral %s requests to %s through the v4 helper',
  async (signingAlgo, endpointPath) => {
    const request = new Request(`https://example.test${endpointPath}`, {
      method: 'POST',
    });

    await expect(
      prepareE2eeV4Request({
        request,
        modelKey: { signingAlgo, publicKey: fixture.signer },
        keyMode: 'ephemeral',
      }),
    ).rejects.toMatchObject({
      failure: { code: 'api.invalid_input', details: { field: 'keyMode' } },
    });
  },
);

test.each([
  ['raw', fixture.ecdsa_public_key],
  ['SEC1', `04${fixture.ecdsa_public_key}`],
  ['0x-prefixed SEC1', `0x04${fixture.ecdsa_public_key}`],
])(
  'the v4 helper pins a canonical %s ECDSA key for Chat',
  async (_, publicKey) => {
    const prepared = await prepareE2eeV4Request({
      request: new Request('https://example.test/v1/chat/completions', {
        method: 'POST',
        body: JSON.stringify({ model: fixture.model, messages: [] }),
      }),
      modelKey: { signingAlgo: 'ecdsa', publicKey },
      keyMode: 'ephemeral',
    });

    expect(prepared.request.headers.get('x-key-mode')).toBe('ephemeral');
    expect(prepared.request.headers.get('x-signing-algo')).toBe('ecdsa');
    expect(prepared.request.headers.get('x-model-pub-key')).toBe(
      fixture.ecdsa_public_key,
    );
    expect(await prepared.request.json()).toMatchObject({
      encrypted_request: expect.any(String),
    });
  },
);

test('ephemeral ECDSA evidence binds the full secp256k1 public key', async () => {
  const evidence = Buffer.from(fixture.ecdsa_report_data, 'hex');
  await expect(
    verifyEphemeralModelReportData(
      evidence,
      fixture.nonce,
      fixture.ecdsa_public_key,
      fixture.model,
      'ecdsa',
    ),
  ).resolves.toBeUndefined();

  for (const [key, model, algo] of [
    ['11'.repeat(64), fixture.model, 'ecdsa'],
    [fixture.ecdsa_public_key, 'different-model', 'ecdsa'],
    [fixture.signer, fixture.model, 'ed25519'],
  ] as const) {
    await expect(
      verifyEphemeralModelReportData(evidence, fixture.nonce, key, model, algo),
    ).rejects.toThrow();
  }
});

test('a stale key evicts evidence without submitting inference again', async () => {
  const gateway = createTestGateway();
  const quotes = new Map<string, Buffer>();
  const modelBytes = Buffer.from(model);
  const modelLength = Buffer.alloc(4);
  modelLength.writeUInt32BE(modelBytes.length);

  let sent = 0;
  const fetch = jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(async (input, init) => {
      const request = new Request(input, init);
      const url = new URL(request.url);
      if (url.pathname === '/v1/chat/completions') {
        sent += 1;
        expect(request.headers.get('x-key-mode')).toBe('ephemeral');
        expect(request.headers.get('x-model-pub-key')).toMatch(
          /^[a-f0-9]{64}$/,
        );
        const envelope: unknown = await request.json();
        expect(envelope).toEqual({
          model,
          stream: false,
          encrypted_request: expect.any(String),
        });
        return Response.json(
          { error: { code: 'stale_model_key' } },
          { status: 409 },
        );
      }

      const response = await gateway.fetch(request);
      if (
        !url.searchParams.has('model') ||
        url.pathname !== '/v1/attestation/report'
      )
        return response;
      expect(url.searchParams.get('key_mode')).toBe('ephemeral');
      const { model_attestations: reports } = (await response.json()) as {
        model_attestations: Array<{
          intel_quote: string;
          signing_address: string;
          request_nonce: string;
        }>;
      };
      return Response.json({
        model_attestations: reports.map((report) => {
          const digest = createHash('sha256')
            .update('nearai-ephemeral-ed25519-model-key-v1\0')
            .update(Buffer.from(report.signing_address, 'hex'))
            .update(modelLength)
            .update(modelBytes)
            .update(Buffer.from([0]))
            .digest();
          const reportData = Buffer.concat([
            digest,
            Buffer.from(report.request_nonce, 'hex'),
          ]);
          quotes.set(report.intel_quote, reportData);
          return {
            ...report,
            key_mode: 'ephemeral',
            model_name: model,
            report_data: reportData.toString('hex'),
          };
        }),
      });
    });

  try {
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      e2eeVersion: 4,
      modelKeyMode: 'ephemeral',
      modelVerification: {
        verifiers: {
          tdxQuote: (quote) => {
            const original = gateway.tdxQuoteVerifier(quote);
            const reportData = quotes.get(quote);
            if (reportData === undefined)
              throw new Error('missing ephemeral quote');
            return { ...original, reportData };
          },
        },
      },
    });
    const request = {
      model,
      messages: [{ role: 'user' as const, content: 'hello' }],
    };
    await expect(client.chat.completions.create(request)).rejects.toMatchObject(
      { status: 409 },
    );
    expect(sent).toBe(1);
    expect(gateway.state.modelAttestationRequests).toBe(1);

    await expect(client.chat.completions.create(request)).rejects.toMatchObject(
      { status: 409 },
    );
    expect(sent).toBe(2);
    expect(gateway.state.modelAttestationRequests).toBe(2);
  } finally {
    fetch.mockRestore();
  }
});
