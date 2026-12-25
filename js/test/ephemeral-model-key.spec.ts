import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import nacl from 'tweetnacl';
import fixture from '../../test-fixtures/ephemeral-model-key.json';
import { verifyEphemeralModelReportData } from '../src/attestation/model-key';
import { decodeEphemeralCandidates } from '../src/boundaries/cloud-api';
import {
  createChatCompletion,
  InferenceClient,
  type InferenceClientOptions,
  type VerifyDeploymentOptions,
  verifyDeployment,
} from '../src/browser';
import { createGatewayTransport } from '../src/browser/deployment';
import { Deployments } from '../src/client/deployments';
import { resolveClientOptions } from '../src/client/options';
import { bindReceipt } from '../src/client/target';
import { nextCandidate } from '../src/deployment/session';
import { prepareE2eeV4Request } from '../src/encryption/request';
import { verifyReceipt } from '../src/response/verify';
import {
  createTestGateway,
  inferenceClientOptions,
  model,
  verifyDeploymentOptions,
} from './inference-client-fixtures';
import { createOhttpEndpoint } from './ohttp-fixtures';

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

type ChatReply = (attempt: number) => Response;

async function ephemeralChat(
  stream: boolean,
  ohttp: boolean,
  reply: ChatReply,
) {
  const gateway = createTestGateway({ includeSecondModelAttestation: true });
  const pins: Array<string | null> = [];
  const quotes = new Map<string, Buffer>();
  const modelBytes = Buffer.from(model);
  const modelLength = Buffer.alloc(4);
  modelLength.writeUInt32BE(modelBytes.length);

  const innerFetch: typeof globalThis.fetch = async (input, init) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    if (url.pathname === '/v1/chat/completions') {
      pins.push(request.headers.get('x-model-pub-key'));
      expect(request.headers.get('x-key-mode')).toBe('ephemeral');
      expect(request.headers.get('x-model-pub-key')).toMatch(/^[a-f0-9]{64}$/);
      const envelope: unknown = await request.json();
      expect(envelope).toEqual({
        model,
        stream,
        encrypted_request: expect.any(String),
      });
      return reply(pins.length);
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

  const options: VerifyDeploymentOptions = {
    ...verifyDeploymentOptions(gateway),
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
  };
  const client = new InferenceClient({ ...options, e2ee: true });
  const request = {
    model,
    stream,
    messages: [{ role: 'user' as const, content: 'hello' }],
  };

  return { client, options, request, gateway, pins, fetch };
}

test('verifyDeployment selects an ephemeral key without sending a prompt', async () => {
  const { options, pins, fetch } = await ephemeralChat(false, false, () => {
    throw new Error('unexpected Chat request');
  });
  try {
    const { models, modelKey } = await verifyDeployment(model, options);
    expect(models).toHaveLength(2);
    expect(models.map((report) => report.signingPublicKey)).toContain(
      modelKey?.publicKey,
    );
    expect(pins).toHaveLength(0);
  } finally {
    fetch.mockRestore();
  }
});

test('standalone Chat uses the verified ephemeral key mode', async () => {
  const { options, request, pins, fetch } = await ephemeralChat(
    false,
    false,
    () => new Response(null, { status: 409 }),
  );
  try {
    const { modelKey } = await verifyDeployment(model, options);
    expect(modelKey?.keyMode).toBe('ephemeral');
    await expect(
      createChatCompletion(request, {
        baseUrl: options.baseUrl,
        apiKey: 'test',
        modelKey,
        e2ee: true,
      }),
    ).rejects.toMatchObject({ status: 409 });
    expect(pins).toEqual([modelKey?.publicKey]);
  } finally {
    fetch.mockRestore();
  }
});

test.each([false, true])(
  'key rotation respects the retry veto (%s)',
  async (veto) => {
    const { client, request, pins, fetch } = await ephemeralChat(
      false,
      false,
      () =>
        Response.json(
          { error: { code: 'stale_model_key' } },
          {
            status: 409,
            headers: veto
              ? { 'x-should-retry': 'false' }
              : { 'retry-after-ms': '1' },
          },
        ),
    );
    try {
      await expect(
        client.chat.completions.create(request, { maxRetries: 1 }),
      ).rejects.toMatchObject({ status: 409 });
      if (veto) {
        expect(pins).toHaveLength(1);
        await expect(
          client.chat.completions.create(request),
        ).rejects.toMatchObject({ status: 409 });
      }
      expect(pins).toHaveLength(2);
      expect(pins[1]).not.toBe(pins[0]);
    } finally {
      fetch.mockRestore();
    }
  },
);

test.each(
  fixture.recovery.flatMap((testCase) =>
    [false, true].flatMap((stream) =>
      [false, true].map((ohttp) => ({ ...testCase, stream, ohttp })),
    ),
  ),
)(
  'recovery without replay: $name stream=$stream ohttp=$ohttp',
  async ({ status, body, stream, ohttp, rotate }) => {
    const { client, request, gateway, pins, fetch } = await ephemeralChat(
      stream,
      ohttp,
      () =>
        new Response(body, {
          status,
          headers: { 'content-type': 'application/json' },
        }),
    );
    try {
      for (let attempt = 1; attempt <= 3; attempt++) {
        await expect(
          client.chat.completions.create(request),
        ).rejects.toMatchObject({ status });
        expect(pins).toHaveLength(attempt);
        expect(gateway.state.modelAttestationRequests).toBe(
          rotate && attempt === 3 ? 2 : 1,
        );
      }
      expect(pins[0] !== pins[1]).toBe(rotate);
    } finally {
      fetch.mockRestore();
    }
  },
);

test('client.fetch retries an interrupted key refusal by status without rotating', async () => {
  const { status, body, next_body, max_retries, sends } =
    fixture.interrupted_rejection;
  const { client, request, gateway, pins, fetch } = await ephemeralChat(
    true,
    false,
    (attempt) => {
      const interrupted = new ReadableStream({
        start(controller) {
          controller.enqueue(new TextEncoder().encode(body));
        },
        pull(controller) {
          controller.error(new TypeError('interrupted'));
        },
      });
      return new Response(attempt === 1 ? interrupted : next_body, {
        status,
        headers: { 'content-type': 'application/json', 'retry-after': '0' },
      });
    },
  );
  try {
    const response = await client.fetch(
      new URL('chat/completions', client.getBaseUrl()),
      {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(request),
        maxRetries: max_retries,
      },
    );
    expect(response.status).toBe(status);
    expect(pins).toHaveLength(sends);
    expect(pins[1]).toBe(pins[0]);
    expect(gateway.state.modelAttestationRequests).toBe(1);
  } finally {
    fetch.mockRestore();
  }
});

function testSessions(options: InferenceClientOptions) {
  return new Deployments(
    resolveClientOptions(options),
    createGatewayTransport(options.gatewayVerification),
  );
}

test('reports the first error after checking every failed ephemeral replica', async () => {
  const gateway = createTestGateway({ includeSecondModelAttestation: true });
  const fetch = jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(gateway.fetch);
  const first = new Error('first quote rejected');
  const intel = jest
    .fn()
    .mockRejectedValueOnce(first)
    .mockRejectedValueOnce(new Error('second quote rejected'));
  try {
    const sessions = testSessions({
      ...inferenceClientOptions(gateway),
      e2eeVersion: 4,
      modelKeyMode: 'ephemeral',
      modelVerification: { verifiers: { cpu: { intel } } },
    });
    await expect(sessions.verify(model)).rejects.toMatchObject({
      failure: { code: 'quote.verification_failed' },
      cause: first,
      partialResult: { models: [] },
    });
    expect(intel).toHaveBeenCalledTimes(2);
  } finally {
    fetch.mockRestore();
  }
});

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
        reports.unshift({ ...firstReport, key_mode: 'future' });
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
      const sessions = testSessions({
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
      const session = await sessions.forRequest(model);
      const reports = session.evidence.models;
      expect(reports).toHaveLength(2);
      expect(session.route?.modelKey.publicKey).toBe(
        reports[chosen]?.signingPublicKey,
      );
      const cached = await sessions.forRequest(model);
      expect(cached.route?.modelKey.publicKey).toBe(
        reports[chosen]?.signingPublicKey,
      );
      expect(random).toHaveBeenCalledTimes(1);
      const rotated = nextCandidate(session);
      expect(rotated?.route?.modelKey.publicKey).toBe(
        reports[1 - chosen]?.signingPublicKey,
      );
      expect(rotated && nextCandidate(rotated)).toBeUndefined();
      expect(rotated?.evidence.verifiedAt).toBe(session.evidence.verifiedAt);

      random.mockReturnValue(chosen === 0 ? 0.999999 : 0);
      const clock = jest
        .spyOn(Date, 'now')
        .mockReturnValue(Date.now() + 3_600_001);
      const refreshed = await sessions.forRequest(model);
      clock.mockRestore();
      expect(refreshed.route?.modelKey.publicKey).toBe(
        reports[1 - chosen]?.signingPublicKey,
      );
      expect(random).toHaveBeenCalledTimes(2);
      expect(session.route?.modelKey.publicKey).toBe(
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
          verifyReceipt(bindReceipt(session, 'modelOnly'), {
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
    const sessions = testSessions(inferenceClientOptions(gateway));
    const session = await sessions.forRequest(model);
    expect(session.route?.modelKey.publicKey).toBe(
      session.evidence.models[0]?.signingPublicKey,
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
    const verify = (model: string) =>
      verifyEphemeralModelReportData(
        report,
        fixture.nonce,
        vector.public_key,
        model,
        algo,
      );
    if (vector.tls_fingerprint) {
      await expect(verify(vector.model)).rejects.toThrow();
      return;
    }
    await expect(verify(vector.model)).resolves.toBeUndefined();
    await expect(verify('other-model')).rejects.toThrow();
  },
);

test.each([
  null,
  { model_attestations: null },
  { model_attestations: {} },
  { model_attestations: [null, {}] },
])('ephemeral decoding rejects unusable envelope or candidate set', (value) => {
  expect(() => decodeEphemeralCandidates(value)).toThrow();
});
