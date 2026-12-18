import { decodeModelAttestationReport } from '../src/boundaries/cloud-api';
import { createOhttpEndpoint } from './ohttp-fixtures';
import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import nacl from 'tweetnacl';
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

test.each(
  [409, 429, 503].flatMap((status) =>
    [false, true].flatMap((stream) =>
      [false, true].flatMap((ohttp) =>
        [false, true].map((rotate) => ({ status, stream, ohttp, rotate })),
      ),
    ),
  ),
)('recovery without replay: %o', async ({ status, stream, ohttp, rotate }) => {
  const gateway = createTestGateway({ includeSecondModelAttestation: true });
  const pins: Array<string | null> = [];
  const quotes = new Map<string, Buffer>();
  const modelBytes = Buffer.from(model);
  const modelLength = Buffer.alloc(4);
  modelLength.writeUInt32BE(modelBytes.length);

  let sent = 0;
  const innerFetch: typeof globalThis.fetch = async (input, init) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    if (url.pathname === '/v1/chat/completions') {
      sent += 1;
      pins.push(request.headers.get('x-model-pub-key'));
      expect(request.headers.get('x-key-mode')).toBe('ephemeral');
      expect(request.headers.get('x-model-pub-key')).toMatch(/^[a-f0-9]{64}$/);
      const envelope: unknown = await request.json();
      expect(envelope).toEqual({
        model,
        stream,
        encrypted_request: expect.any(String),
      });
      return Response.json(
        {
          error: {
            code: rotate
              ? status === 409
                ? 'stale_model_key'
                : 'ephemeral_replica_unavailable'
              : 'rate_limit_exceeded',
          },
        },
        { status },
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
  };
  const endpoint = ohttp
    ? await createOhttpEndpoint({
        fetch: innerFetch,
        signingKey: nacl.sign.keyPair.fromSeed(new Uint8Array(32).fill(1)),
      })
    : undefined;
  const fetch = jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(endpoint?.fetch ?? innerFetch);

  try {
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      e2eeVersion: 4,
      ...(ohttp ? { ohttp: true as const } : { ohttp: undefined }),
      signingAlgo: 'ed25519',
      modelKeyMode: 'ephemeral',
      modelVerification: {
        verifiers: {
          cpu: {
            intel: (quote) => {
              const original = gateway.tdxQuoteVerifier(quote);
              const reportData = quotes.get(quote);
              if (reportData === undefined)
                throw new Error('missing ephemeral quote');
              return { ...original, reportData };
            },
          },
        },
      },
    });
    const request = {
      model,
      stream,
      messages: [{ role: 'user' as const, content: 'hello' }],
    };
    await expect(client.chat.completions.create(request)).rejects.toMatchObject(
      { status },
    );
    expect(sent).toBe(1);
    expect(gateway.state.modelAttestationRequests).toBe(1);

    await expect(client.chat.completions.create(request)).rejects.toMatchObject(
      { status },
    );
    expect(sent).toBe(2);
    expect(gateway.state.modelAttestationRequests).toBe(1);
    expect(pins[0] !== pins[1]).toBe(rotate);
    await expect(client.chat.completions.create(request)).rejects.toMatchObject(
      { status },
    );
    expect(sent).toBe(3);
    expect(gateway.state.modelAttestationRequests).toBe(rotate ? 2 : 1);
  } finally {
    fetch.mockRestore();
  }
});

class SessionTestClient extends InferenceClient {
  session(forceRefresh = false) {
    return this.startVerification(model, forceRefresh);
  }
}

test.each([0, 1])(
  'ephemeral sessions pin choice %i for encryption and receipt verification',
  async (chosen) => {
    const gateway = createTestGateway({ includeSecondModelAttestation: true });
    const quotes = new Map<string, Buffer>();
    const modelBytes = Buffer.from(model);
    const length = Buffer.alloc(4);
    length.writeUInt32BE(modelBytes.length);
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async (input, init) => {
        const request = new Request(input, init);
        const response = await gateway.fetch(request);
        if (!new URL(request.url).searchParams.has('model')) return response;
        const payload = (await response.json()) as {
          model_attestations: Array<{
            intel_quote: string;
            signing_address: string;
            request_nonce: string;
          }>;
        };
        const reports = payload.model_attestations.map((report) => {
          const digest = createHash('sha256')
            .update('nearai-ephemeral-ed25519-model-key-v1\0')
            .update(Buffer.from(report.signing_address, 'hex'))
            .update(length)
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
        });
        const firstReport = reports[0];
        if (!firstReport) throw new Error('Expected a model report');
        reports.push({ ...firstReport, key_mode: 'future' });
        const { intel_quote: _quote, ...malformed } = firstReport;
        void _quote;
        return Response.json({
          model_attestations: [malformed, ...reports, malformed],
        });
      });
    const random = jest
      .spyOn(Math, 'random')
      .mockReturnValue(chosen === 0 ? 0 : 0.999999);

    try {
      const client = new SessionTestClient({
        ...inferenceClientOptions(gateway),
        e2eeVersion: 4,
        modelKeyMode: 'ephemeral',
        modelVerification: {
          verifiers: {
            cpu: {
              intel: (quote) => {
                const original = gateway.tdxQuoteVerifier(quote);
                const reportData = quotes.get(quote);
                if (reportData === undefined)
                  throw new Error('missing quote binding');
                return { ...original, reportData };
              },
            },
          },
        },
      });
      const session = await client.session();
      const reports = session.attestationResult.models;
      expect(reports).toHaveLength(2);
      expect(session.modelKey?.publicKey).toBe(
        reports[chosen]?.signingPublicKey,
      );
      expect(await client.session()).toBe(session);
      expect(random).toHaveBeenCalledTimes(1);
      const rotated = session.nextCandidate?.();
      expect(rotated?.modelKey?.publicKey).toBe(
        reports[1 - chosen]?.signingPublicKey,
      );
      expect(rotated?.nextCandidate?.()).toBeUndefined();
      expect(rotated?.attestationResult.verifiedAt).toBe(
        session.attestationResult.verifiedAt,
      );

      random.mockReturnValue(chosen === 0 ? 0.999999 : 0);
      const clock = jest
        .spyOn(Date, 'now')
        .mockReturnValue(Date.now() + 3_600_001);
      const refreshed = await client.session();
      clock.mockRestore();
      expect(refreshed.modelKey?.publicKey).toBe(
        reports[1 - chosen]?.signingPublicKey,
      );
      expect(random).toHaveBeenCalledTimes(2);
      expect(session.modelKey?.publicKey).toBe(
        reports[chosen]?.signingPublicKey,
      );

      const requestBody = Buffer.from(JSON.stringify({ model }));
      const responseBody = Buffer.from('{}');
      const signedText = `${model}:${createHash('sha256').update(requestBody).digest('hex')}:${createHash('sha256').update(responseBody).digest('hex')}`;
      for (const index of [0, 1]) {
        const key = nacl.sign.keyPair.fromSeed(
          new Uint8Array(32).fill(index + 2),
        );
        const signature = {
          kind: 'provider_tee' as const,
          signer: {
            signingAlgo: 'ed25519' as const,
            signingAddress: Buffer.from(key.publicKey).toString('hex'),
          },
          signedText,
          signature: Buffer.from(
            nacl.sign.detached(Buffer.from(signedText), key.secretKey),
          ).toString('hex'),
        };
        const verify = () =>
          session.verifyResponse({
            id: 'receipt',
            requestBody,
            responseBody,
            signature,
          });
        if (index === chosen) {
          expect(verify()).toMatchObject({ attestations: [reports[chosen]] });
        } else {
          expect(verify).toThrow(
            expect.objectContaining({
              failure: expect.objectContaining({
                code: 'signature.signer_mismatch',
              }),
            }),
          );
        }
      }
    } finally {
      random.mockRestore();
      fetch.mockRestore();
    }
  },
);

test('default mode keeps the first eligible report without random selection', async () => {
  const gateway = createTestGateway({ includeSecondModelAttestation: true });
  const fetch = jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(gateway.fetch);
  const random = jest.spyOn(Math, 'random');
  try {
    const client = new SessionTestClient(inferenceClientOptions(gateway));
    const session = await client.session();
    expect(session.modelKey?.publicKey).toBe(
      session.attestationResult.models[0]?.signingPublicKey,
    );
    expect(random).not.toHaveBeenCalled();
  } finally {
    random.mockRestore();
    fetch.mockRestore();
  }
});

test.each(fixture.vectors)(
  'shared binding vector: $algorithm $model TLS=$tls_fingerprint',
  async (vector) => {
    const algo = vector.algorithm as 'ed25519' | 'ecdsa';
    const report = Buffer.from(vector.report_data, 'hex');
    const tls = vector.tls_fingerprint ?? undefined;
    await expect(
      verifyEphemeralModelReportData(
        report,
        fixture.nonce,
        vector.public_key,
        vector.model,
        algo,
        tls,
      ),
    ).resolves.toBeUndefined();
    await expect(
      verifyEphemeralModelReportData(
        report,
        fixture.nonce,
        vector.public_key,
        'other-model',
        algo,
        tls,
      ),
    ).rejects.toThrow();
    if (tls !== undefined) {
      await expect(
        verifyEphemeralModelReportData(
          report,
          fixture.nonce,
          vector.public_key,
          vector.model,
          algo,
        ),
      ).rejects.toThrow();
    }
  },
);

test.each([
  null,
  { model_attestations: null },
  { model_attestations: {} },
  { model_attestations: [null, {}] },
])('ephemeral decoding rejects unusable envelope or candidate set', (value) => {
  expect(() => decodeModelAttestationReport(value, true)).toThrow();
});
