import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import * as typesafe from '@typesafe-ai/sdk';
import { InferenceClient, VerificationError } from '../src';
import { createEcdsaGateway, modelPublicKey } from './ecdsa-gateway-fixtures';
import * as v from 'valibot';
import { SystemOneResponseSchema } from '../src/schemas';
import { tlsFingerprint } from './fixtures';
import {
  baseUrl,
  inferenceClientOptions,
  jsonResponse,
  keyHex,
  keyPair,
  mockNodeGatewayAttestation,
  model,
  retainedCapture,
  TestNodeInferenceClient,
} from './inference-client-fixtures';

import {
  boxBounds,
  decisionGateway,
  officialClient,
  decisionRequest,
  decisionResponse,
  imagePart,
  officialRequest,
} from './systemone-fixtures';

describe('System One response vectors', () => {
  const vectors: {
    valid: {
      usage: { input_tokens: number | null; output_tokens: number | null };
    }[];
    invalid: Record<string, unknown>;
  } = JSON.parse(
    readFileSync(
      resolve(__dirname, '../../test-fixtures/systemone-responses.json'),
      'utf8',
    ),
  );

  test.each(vectors.valid)('accepts valid response %#', (value) => {
    const response = v.parse(SystemOneResponseSchema, value);
    expect(Object.hasOwn(response.answers, '__proto__')).toBe(true);
    expect(response.usage.input_tokens).toBe(value.usage.input_tokens);
    expect(response.usage.output_tokens).toBe(value.usage.output_tokens);
  });

  test.each(Object.entries(vectors.invalid))('rejects %s', (_, value) => {
    expect(v.safeParse(SystemOneResponseSchema, value).success).toBe(false);
  });
});

describe('systemone decisions', () => {
  afterEach(() => {
    jest.restoreAllMocks();
    jest.useRealTimers();
  });

  test('fetch preserves JSON assets, reference strings, and receipt bytes', async () => {
    const request = {
      model,
      assets: {
        '<photo>': { format: 'png', data_base64: 'ZmFrZS1pbWFnZQ==' },
      },
      state: { '<photo>': ['<photo>', imagePart] },
      questions: {
        region: { type: 'box', instructions: 'Locate <photo> — now' },
        match: {
          type: 'score',
          instructions: 'Rate the match.',
          criteria: ['Different', '<photo>'],
        },
      },
    };
    const legend = { '0': 'Different', '1': '<photo>' };
    const fixture = decisionGateway({
      response: {
        ...decisionResponse,
        answers: {
          region: { type: 'box', box: boxBounds },
          match: {
            type: 'score',
            score: 1,
            confidence: 0.9,
            probabilities: { '0': 0.1, '1': 0.9 },
            legend,
          },
        },
      },
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const body = `${JSON.stringify(request, null, 2)}\n`;
    const response = await client.fetch(`${baseUrl}systemone`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body,
    });
    expect((await response.json()).answers.match.legend).toEqual(legend);
    const id = response.headers.get('x-generation-id') ?? '';
    expect(await fixture.requests[0].text()).toBe(body);
    await expect(client.verifyResponse(id)).resolves.toMatchObject({
      signatureKind: 'gateway',
    });
    expect(fixture.requests).toHaveLength(1);
  });

  test.each([
    { type: 'box' },
    { type: 'box', box: null },
    { type: 'box', box: { bottom: 1, left: 0, right: 1 } },
    ...[null, true, '0.31'].map((top) => ({
      type: 'box',
      box: { ...boxBounds, top },
    })),
    { type: 'box', box: boxBounds, confidence: '0.82' },
  ])(
    'rejects malformed Box answer %j without retaining a receipt',
    async (answer) => {
      const fixture = decisionGateway({
        response: {
          ...decisionResponse,
          answers: { region: answer },
        },
      });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      await expect(
        client.systemOne({
          ...officialRequest,
          questions: { region: typesafe.box('Locate the rectangle') },
        }),
      ).rejects.toMatchObject({
        failure: { code: 'api.invalid_response' },
      });
      await expect(
        client.verifyResponse('decision-receipt'),
      ).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });
      expect(fixture.requests).toHaveLength(1);
    },
  );

  test.each([
    { status: 400, missingId: false, code: 'api.http_status' },
    { status: 200, missingId: true, code: 'api.invalid_response' },
  ])('preserves $code when response cleanup fails', async (scenario) => {
    for (const alreadyErrored of [false, true]) {
      const fixture = decisionGateway(scenario);
      const cause = new Error('response cleanup failed');
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(async (input, init) => {
          const url = input instanceof Request ? input.url : String(input);
          const response = await fixture.fetch(input, init);
          if (url.endsWith('/systemone')) {
            return new Response(
              new ReadableStream({
                start(controller) {
                  if (alreadyErrored) controller.error(cause);
                },
                cancel() {
                  return Promise.reject(cause);
                },
              }),
              response,
            );
          }
          return response;
        });
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      await expect(
        client.fetch(new URL('systemone', baseUrl), {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(decisionRequest),
        }),
      ).rejects.toMatchObject({
        name: 'ApiError',
        failure: { code: scenario.code },
        retryable: false,
      });
      expect(fixture.requests).toHaveLength(1);
      expect(fixture.signaturePaths).toHaveLength(0);
    }
  });

  test('requires a model before sending a System One request', async () => {
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockRejectedValue(new Error());
    const client = new InferenceClient({
      baseUrl,
      apiKey: 'test-key',
      e2ee: false,
    });
    const { state, questions } = officialRequest;
    await expect(
      // @ts-expect-error The model is required by the verified client.
      client.systemOne({ state, questions }),
    ).rejects.toMatchObject({
      failure: { code: 'api.invalid_input' },
    });
    expect(fetch).not.toHaveBeenCalled();
  });

  test.each([{}, { instructions: null }])(
    'rejects missing or null instructions before sending',
    async (fields) => {
      const fixture = decisionGateway();
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      await expect(
        client.systemOne({
          ...officialRequest,
          questions: {
            q: { type: 'choice', ...fields, criteria: { keep: null } },
          },
        }),
      ).rejects.toMatchObject({ failure: { code: 'api.invalid_input' } });
      expect(fixture.requests).toHaveLength(0);
    },
  );

  test('preserves the official status error for a rate-limited decision', async () => {
    const fixture = decisionGateway({ status: 429 });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    await expect(client.systemOne(officialRequest)).rejects.toMatchObject({
      status: 429,
    });
    expect(fixture.requests).toHaveLength(1);
  });
  test.each([
    {},
    'not JSON',
    { ...decisionResponse, answers: {} },
    {
      ...decisionResponse,
      answers: { billing: { type: 'noul', noul: 'yes' } },
    },
    {
      ...decisionResponse,
      answers: { billing: { type: 'noul', noul: 2 } },
    },
  ])(
    'rejects a malformed decision before recording its receipt',
    async (response) => {
      const fixture = decisionGateway({ response });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });

      await expect(client.systemOne(officialRequest)).rejects.toMatchObject({
        failure: { code: 'api.invalid_response' },
      });
      await expect(
        client.verifyResponse('decision-receipt'),
      ).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });
      expect(fixture.requests).toHaveLength(1);
      expect(fixture.signaturePaths).toHaveLength(0);
    },
  );

  test('forwarded retry options cannot replay a failed inference', async () => {
    const fixture = decisionGateway({ status: 503 });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    await expect(
      client.systemOne(officialRequest, {
        // @ts-expect-error Retry overrides are not part of the native API.
        retry: { maxRetries: 1 },
      }),
    ).rejects.toMatchObject({ status: 503 });
    expect(fixture.requests).toHaveLength(1);
  });

  test('drops stale body headers from native System One requests', async () => {
    const fixture = decisionGateway({});
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const options = inferenceClientOptions(fixture.gateway);
    const client = new InferenceClient({
      ...options,
      e2ee: false,
      headers: { ...options.headers, 'content-encoding': 'gzip' },
    });
    const result = await client.systemOne(officialRequest, {
      headers: { 'content-digest': 'stale' },
    });
    const { headers } = fixture.requests[0];
    expect(headers.has('content-encoding')).toBe(false);
    expect(headers.has('content-digest')).toBe(false);
    await expect(
      client.verifyResponse(result.decisionId),
    ).resolves.toBeDefined();
  });

  test('preserves null and zero token counts on System One decisions', async () => {
    const usage = { input_tokens: null, output_tokens: 0 };
    const fixture = decisionGateway({
      response: { ...decisionResponse, usage },
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });

    expect((await client.systemOne(officialRequest)).usage).toEqual(usage);
  });

  test.each(['native', 'official'] as const)(
    '%s sends TypeSafe image assets as JSON and verifies the Box receipt',
    async (api) => {
      const fixture = decisionGateway({
        response: {
          ...decisionResponse,
          answers: {
            region: { type: 'box', box: boxBounds },
          },
        },
      });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const png = 'iVBORw0KGgo=';
      const jpeg = '/9j/2Q==';
      const inline = typesafe.Image.fromBase64(png);
      const request = {
        model,
        state: [imagePart, inline, '<photo>'],
        assets: { '<photo>': typesafe.Image.fromBase64(jpeg) },
        questions: { region: typesafe.box('Locate the rectangle') },
      };
      const sdk = api === 'native' ? client : officialClient(client);
      const { data, response } = await sdk.systemOne(request).withResponse();
      const sent = fixture.requests[0];
      expect(sent.headers.get('content-type')).toBe('application/json');
      expect(await sent.json()).toEqual({
        ...request,
        state: [imagePart, String(inline), '<photo>'],
        assets: {
          [String(inline)]: { type: 'image', format: 'png', data_base64: png },
          '<photo>': { type: 'image', format: 'jpeg', data_base64: jpeg },
        },
      });
      expect(data.answers.region.box).toEqual(boxBounds);
      if (api === 'native') expect(data.answers.region.confidence).toBeNull();
      const id = response.headers.get('x-generation-id');
      if (!id) throw new Error('missing receipt ID');
      await expect(client.verifyResponse(id)).resolves.toMatchObject({
        signatureKind: 'gateway',
      });
      expect(fixture.requests).toHaveLength(1);
    },
  );

  test.each(['native', 'official'])(
    '%s System One client verifies a response decoded by Fetch',
    async (api) => {
      const fixture = decisionGateway({ encoding: 'br' });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      let id: string;
      if (api === 'native') {
        const result = await client.systemOne(decisionRequest);
        expect(result.answers).toEqual(decisionResponse.answers);
        id = result.decisionId;
      } else {
        const { data, response } = await officialClient(client)
          .systemOne(officialRequest)
          .withResponse();
        expect(data.answers.billing.noul).toBe(0.98);
        expect(response.headers.has('content-encoding')).toBe(false);
        id = response.headers.get('x-generation-id') ?? '';
      }
      expect(id).toBe('decision-receipt');
      await expect(client.verifyResponse(id)).resolves.toMatchObject({
        id,
        signatureKind: 'gateway',
      });
      expect(fixture.requests).toHaveLength(1);
    },
  );

  test.each([false, true])(
    'TypeSafe SDK uses the pinned transport and header receipt (provider TEE: %s)',
    async (tee) => {
      const fixture = decisionGateway({
        tee,
        includeModelPublicKey: true,
        decisionId: 'header-receipt',
      });
      mockNodeGatewayAttestation({ gateway: fixture.gateway });
      const unpinned = jest
        .spyOn(globalThis, 'fetch')
        .mockRejectedValue(new Error('Must use pinned transport'));
      const client = new TestNodeInferenceClient(
        {
          ...inferenceClientOptions(fixture.gateway),
          e2ee: false,
          apiKey: 'owner-key',
        },
        fixture.fetch,
      );
      const typesafeClient = officialClient(client);
      const { data, response, requestId } = await typesafeClient
        .systemOne(officialRequest, {
          headers: { 'x-model-pub-key': 'stale', 'x-client-pub-key': 'stale' },
        })
        .withResponse();
      expect(data.answers.billing.noul).toBe(0.98);
      expect(data.answers.team.choice).toBe('billing');
      expect(data.answers.urgency.score).toBe(0.6);
      expect(requestId).toBeUndefined(); // Upstream request ID is not the NEAR receipt.
      const id = response.headers.get('x-generation-id');
      expect(id).toBe('header-receipt');
      if (id === null) throw new Error('Missing receipt ID');
      const verified = await client.verifyResponse(id);
      expect(verified.signatureKind).toBe(tee ? 'provider_tee' : 'gateway');
      await expect(
        client.verifyResponse('decision-receipt'),
      ).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });
      const { data: native, response: raw } = await client
        .systemOne(officialRequest)
        .withResponse();
      const team: 'billing' | 'support' = native.answers.team.choice;
      expect(team).toBe('billing');
      const nativeId = raw.headers.get('x-generation-id');
      expect(native).toEqual({ ...data, decisionId: nativeId });
      await expect(
        client.verifyResponse(native.decisionId),
      ).resolves.toMatchObject({ id: nativeId });
      expect(fixture.gateway.state.gatewayAttestationRequests).toBe(1);
      expect(fixture.requests).toHaveLength(2);
      for (const request of fixture.requests) {
        expect(request.headers.get('authorization')).toBe('Bearer owner-key');
        expect(request.headers.get('x-model-pub-key')).toBe(
          tee ? keyHex(keyPair(2).publicKey) : null,
        );
        expect(request.headers.has('x-client-pub-key')).toBe(false);
        expect(request.headers.get('accept-encoding')).toBe('identity');
        expect(request.headers.get('x-no-aliasing')).toBe('true');
        expect(JSON.parse(await request.text())).toEqual(officialRequest);
      }
      expect(unpinned).not.toHaveBeenCalled();
      expect(client.pinnedSpkiFingerprints).toEqual([tlsFingerprint]);
    },
  );

  test.each(['tamper', 'signer'])(
    'TypeSafe SDK receipt rejects %s without repeating inference',
    async (fault) => {
      const fixture = decisionGateway({
        tee: true,
        includeModelPublicKey: true,
        tamper: fault === 'tamper',
        secondSigner: fault === 'signer',
        encoding: 'br',
      });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const { response } = await officialClient(client)
        .systemOne(officialRequest)
        .withResponse();
      const id = response.headers.get('x-generation-id');
      if (id === null) throw new Error('Missing receipt ID');
      await expect(client.verifyResponse(id)).rejects.toBeInstanceOf(
        VerificationError,
      );
      expect(fixture.requests).toHaveLength(1);
    },
  );

  test.each(['status', 'id'])(
    'TypeSafe SDK surfaces %s failures without retries',
    async (fault) => {
      const fixture = decisionGateway({
        status: fault === 'status' ? 503 : 200,
        missingId: fault === 'id',
      });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      await expect(
        officialClient(client).systemOne(officialRequest),
      ).rejects.toMatchObject({
        cause: {
          failure: {
            code:
              fault === 'status' ? 'api.http_status' : 'api.invalid_response',
          },
        },
      });
      await expect(
        client.verifyResponse('decision-receipt'),
      ).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });
      expect(fixture.requests).toHaveLength(1);
      expect(fixture.signaturePaths).toHaveLength(0);
    },
  );

  test('TypeSafe SDK fails before inference when model key verification fails', async () => {
    const fixture = decisionGateway({
      tee: true,
      includeModelPublicKey: false,
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    await expect(
      officialClient(client).systemOne(officialRequest),
    ).rejects.toMatchObject({
      cause: { failure: { code: 'e2ee.model_public_key_required' } },
    });
    expect(fixture.requests).toHaveLength(0);
    expect(fixture.gateway.state.gatewayAttestationRequests).toBe(1);
  });

  test.each(['e2ee', 'ohttp'])(
    'TypeSafe SDK rejects %s before I/O',
    async (option) => {
      const fixture = decisionGateway();
      const network = jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
        [option]: true,
      });
      await expect(
        officialClient(client).systemOne(officialRequest),
      ).rejects.toMatchObject({
        cause: { failure: { code: 'api.invalid_input' } },
      });
      expect(network).not.toHaveBeenCalled();
    },
  );

  test('raw System One preserves JSON whitespace and query parameters', async () => {
    const fixture = decisionGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const body = `\n${JSON.stringify(officialRequest, null, 2)}\n`;
    const response = await client.fetch(`${baseUrl}systemone?trace=test`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body,
    });
    const id = response.headers.get('x-generation-id');
    if (id === null) throw new Error('Missing receipt ID');
    await client.verifyResponse(id);
    expect(await fixture.requests[0].text()).toBe(body);
    expect(new URL(fixture.requests[0].url).searchParams.get('trace')).toBe(
      'test',
    );
  });

  test.each([
    ['GET', `${baseUrl}systemone`, {}, undefined],
    ['POST', 'https://other.test/v1/systemone', {}, '{}'],
    ['POST', `${baseUrl}responses`, {}, '{}'],
    [
      'POST',
      `${baseUrl}systemone`,
      { 'content-type': 'multipart/form-data' },
      '{}',
    ],
    [
      'POST',
      `${baseUrl}systemone`,
      { 'content-type': 'application/json', 'content-encoding': 'zstd' },
      'compressed',
    ],
    [
      'POST',
      `${baseUrl}systemone`,
      { 'content-type': 'application/json' },
      '{',
    ],
    [
      'POST',
      `${baseUrl}systemone`,
      { 'content-type': 'application/json' },
      JSON.stringify({ model, stream: false }),
    ],
  ] as const)(
    'rejects unsupported raw System One input %s %s %j before I/O',
    async (method, url, headers, body) => {
      const fixture = decisionGateway();
      const network = jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      await expect(
        client.fetch(url, { method, headers, body }),
      ).rejects.toMatchObject({ failure: { code: 'api.invalid_input' } });
      expect(network).not.toHaveBeenCalled();
    },
  );

  test('cancels a stalled System One request body before preflight', async () => {
    const fixture = decisionGateway();
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const controller = new AbortController();
    const reason = new Error('caller cancelled request body');
    let ready!: () => void;
    const reading = new Promise<void>((resolve) => {
      ready = resolve;
    });
    const cancel = jest.fn();
    const init = {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      signal: controller.signal,
      duplex: 'half',
      body: new ReadableStream<Uint8Array>({
        start(stream) {
          stream.enqueue(
            new TextEncoder().encode(JSON.stringify(decisionRequest)),
          );
        },
        pull: ready,
        cancel,
      }),
    };
    const pending = client.fetch(new Request(`${baseUrl}systemone`, init));
    const rejected = expect(pending).rejects.toBe(reason);
    await reading;
    controller.abort(reason);
    await rejected;
    expect(cancel).toHaveBeenCalledWith(reason);
    expect(fetch).not.toHaveBeenCalled();
  }, 2000);

  test.each(['fetch', 'body'])(
    'preserves a caller abort reason during decision %s',
    async (phase) => {
      const fixture = decisionGateway();
      const controller = new AbortController();
      const reason = new Error('caller cancelled decision');
      let ready!: () => void;
      const started = new Promise<void>((resolve) => {
        ready = resolve;
      });
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(async (input, init) => {
          const request = new Request(input, init);
          if (new URL(request.url).pathname !== '/v1/systemone')
            return fixture.fetch(request);
          if (phase === 'fetch')
            return new Promise<Response>((_, reject) => {
              request.signal.addEventListener(
                'abort',
                () => reject(request.signal.reason),
                { once: true },
              );
              ready();
            });
          return new Response(
            new ReadableStream({
              start(stream) {
                request.signal.addEventListener(
                  'abort',
                  () => stream.error(request.signal.reason),
                  { once: true },
                );
                ready();
              },
            }),
            { headers: { 'x-generation-id': 'cancelled' } },
          );
        });
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const pending = client.systemOne(decisionRequest, {
        signal: controller.signal,
      });
      const rejected = expect(pending).rejects.toBe(reason);
      await started;
      controller.abort(reason);
      await rejected;
      expect(fixture.signaturePaths).toHaveLength(0);
    },
  );

  test('verifies a decision when multiple reports share the selected signer', async () => {
    const fixture = decisionGateway({ tee: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const request = new Request(input, init);
      const response = await fixture.fetch(request);
      const url = new URL(request.url);
      if (
        url.pathname === '/v1/attestation/report' &&
        url.searchParams.has('model')
      ) {
        const body = await response.json();
        body.model_attestations.push({ ...body.model_attestations[0] });
        return jsonResponse(body);
      }
      return response;
    });
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const preflight = await client.verify(model);
    expect(preflight.models).toHaveLength(2);
    const result = await client.systemOne(decisionRequest);
    const verified = await client.verifyResponse(result.decisionId);
    if (verified.signatureKind !== 'provider_tee')
      throw new Error('Expected model receipt');
    expect(verified.attestations).toEqual(preflight.models);
    expect(fixture.requests[0].headers.get('x-model-pub-key')).toBe(
      preflight.models[0].signingPublicKey,
    );
  });

  test('rejects a decision signed by another preflight-verified model key', async () => {
    const fixture = decisionGateway({
      tee: true,
      secondSigner: true,
      includeModelPublicKey: true,
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const result = await client.systemOne(decisionRequest);
    await expect(
      client.verifyResponse(result.decisionId),
    ).rejects.toMatchObject({
      failure: { code: 'signature.signer_mismatch' },
    });
  });

  test('requires a model public key before sending a self-hosted decision', async () => {
    const fixture = decisionGateway({
      tee: true,
      includeModelPublicKey: false,
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    await expect(client.systemOne(decisionRequest)).rejects.toMatchObject({
      failure: { code: 'e2ee.model_public_key_required' },
    });
    expect(fixture.requests).toHaveLength(0);
  });

  test('verifies the Gateway before fetching model evidence for decisions', async () => {
    const fixture = decisionGateway({ tee: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    let releaseGateway!: () => void;
    const gatewayPending = new Promise<void>((resolve) => {
      releaseGateway = resolve;
    });
    let gatewayStarted!: () => void;
    const gatewayReady = new Promise<void>((resolve) => {
      gatewayStarted = resolve;
    });
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
      gatewayVerification: {
        verifiers: {
          tdxQuote: async (quote) => {
            gatewayStarted();
            await gatewayPending;
            return fixture.gateway.tdxQuoteVerifier(quote);
          },
        },
      },
      modelVerification: {
        verifiers: {
          tdxQuote: async (quote) => {
            const verified = await fixture.gateway.tdxQuoteVerifier(quote);
            return verified;
          },
        },
      },
    });

    const decision = client.systemOne(decisionRequest);
    try {
      await gatewayReady;
      expect(fixture.gateway.state.metadataModels).toEqual([]);
      expect(fixture.gateway.state.modelAttestationRequests).toBe(0);
      expect(fixture.requests).toHaveLength(0);
    } finally {
      releaseGateway();
    }
    const result = await decision;
    await client.verifyResponse(result.decisionId);
    expect(fixture.requests).toHaveLength(1);
  });

  test.each([false, true])(
    'rejects tampering (provider TEE: %s)',
    async (tee) => {
      const fixture = decisionGateway({ tee, tamper: true, encoding: 'br' });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const result = await client.systemOne(decisionRequest);
      await expect(
        client.verifyResponse(result.decisionId),
      ).rejects.toMatchObject({
        failure: { code: 'signature.payload_mismatch' },
      });
      expect(fixture.requests).toHaveLength(1);
    },
  );

  test('retries only a transient receipt lookup, never inference', async () => {
    const fixture = decisionGateway({ failSignatureOnce: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const result = await client.systemOne(decisionRequest);
    await expect(
      client.verifyResponse(result.decisionId),
    ).rejects.toMatchObject({ retryable: true });
    await expect(
      client.verifyResponse(result.decisionId),
    ).resolves.toMatchObject({
      signatureKind: 'gateway',
    });
    expect(fixture.requests).toHaveLength(1);
    expect(fixture.signaturePaths).toHaveLength(2);
  });

  test('retries an unavailable receipt without repeating inference', async () => {
    const fixture = decisionGateway({ unavailableSignatureOnce: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const result = await client.systemOne(decisionRequest);
    await expect(
      client.verifyResponse(result.decisionId),
    ).rejects.toMatchObject({
      failure: { code: 'api.completion_signature_unavailable' },
    });
    expect(retainedCapture(client, result.decisionId)).toBeDefined();
    await expect(
      client.verifyResponse(result.decisionId),
    ).resolves.toMatchObject({
      signatureKind: 'gateway',
    });
    expect(fixture.requests).toHaveLength(1);
    expect(fixture.signaturePaths).toHaveLength(2);
    expect(retainedCapture(client, result.decisionId)).toBeUndefined();
  });

  test.each([false, true])(
    'rejects an incompatible Gateway signer before a decision (provider TEE: %s)',
    async (tee) => {
      const fixture = decisionGateway({
        tee,
      });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        signingAlgo: 'ecdsa',
        ohttp: false,
        e2ee: false,
      });
      await expect(client.systemOne(decisionRequest)).rejects.toMatchObject({
        failure: { code: 'signature.signer_mismatch' },
      });
      expect(fixture.requests).toHaveLength(0);
      expect(fixture.signaturePaths).toHaveLength(0);
    },
  );

  test.each(['request', 'response_body'] as const)(
    'classifies a System One %s failure without making it retryable',
    async (reason) => {
      const fixture = decisionGateway();
      const cause = new Error('connection reset');
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(async (input, init) => {
          const url = input instanceof Request ? input.url : String(input);
          const response = await fixture.fetch(input, init);
          if (url.endsWith('/systemone')) {
            if (reason === 'request') throw cause;
            return new Response(
              new ReadableStream({
                start(controller) {
                  controller.error(cause);
                },
              }),
              response,
            );
          }
          return response;
        });
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      await expect(client.systemOne(decisionRequest)).rejects.toMatchObject({
        failure: {
          code: 'api.transport_failed',
          details: { resource: 'systemone', reason },
          retryable: false,
        },
        retryable: false,
        cause,
      });
      expect(fixture.requests).toHaveLength(1);
      expect(fixture.signaturePaths).toHaveLength(0);
    },
  );

  test.each([{ e2ee: true }, { e2ee: false, ohttp: true as const }])(
    'rejects encryption before any network request: %j',
    async (options) => {
      const fetch = jest.spyOn(globalThis, 'fetch');
      const client = new InferenceClient({
        baseUrl,
        apiKey: 'test-key',
        ...options,
      });
      await expect(client.systemOne(decisionRequest)).rejects.toMatchObject({
        failure: { code: 'api.invalid_input' },
      });
      expect(fetch).not.toHaveBeenCalled();
    },
  );

  test('rejects pre-aborted calls before any network request', async () => {
    const fetch = jest.spyOn(globalThis, 'fetch');
    const client = new InferenceClient({ baseUrl, apiKey: 'test-key' });
    const signal = AbortSignal.abort(new Error('cancelled'));
    await expect(client.systemOne(decisionRequest, { signal })).rejects.toThrow(
      'cancelled',
    );
    expect(fetch).not.toHaveBeenCalled();
  });

  test('enforces deployment policy before sending private state to an external provider', async () => {
    const fixture = decisionGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
      deploymentPolicy: () => undefined,
    });
    await expect(client.systemOne(decisionRequest)).rejects.toMatchObject({
      failure: { code: 'policy.model_attestation_required' },
    });
    expect(fixture.requests).toHaveLength(0);
  });

  test('uses an opaque generation ID when the JSON body has no ID', async () => {
    const decisionId = 'gen:decision.123/result?part=1';
    const fixture = decisionGateway({ omitBodyId: true, decisionId });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const result = await client.systemOne(decisionRequest);
    expect(result.decisionId).toBe(decisionId);
    expect(fixture.requests).toHaveLength(1);
    await expect(
      client.verifyResponse(result.decisionId),
    ).resolves.toMatchObject({
      id: decisionId,
      signatureKind: 'gateway',
    });
    expect(fixture.signaturePaths).toEqual([
      `/v1/signature/${encodeURIComponent(decisionId)}`,
    ]);
  });

  test('rejects a provider receipt whose signer has no verified attestation', async () => {
    const fixture = decisionGateway({ tee: true, unknownSigner: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const result = await client.systemOne(decisionRequest);
    await expect(
      client.verifyResponse(result.decisionId),
    ).rejects.toMatchObject({
      failure: { code: 'signature.signer_mismatch' },
    });
  });

  test('a failed Gateway quote blocks inference', async () => {
    const fixture = decisionGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
      gatewayVerification: {
        verifiers: {
          tdxQuote: () => {
            throw new Error('invalid quote');
          },
        },
      },
    });
    await expect(client.systemOne(decisionRequest)).rejects.toThrow();
    expect(fixture.requests).toHaveLength(0);
  });

  test.each([undefined, 100])(
    'shares concurrent decision preflight and honors the configured attestation TTL (%s)',
    async (attestationCacheTimeToLiveMs) => {
      const fixture = decisionGateway({ tee: true });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const now = jest.spyOn(Date, 'now').mockReturnValue(0);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
        attestationCacheTimeToLiveMs,
      });
      const ttl = attestationCacheTimeToLiveMs ?? 60 * 60 * 1000;

      await Promise.all([
        client.systemOne(decisionRequest),
        client.systemOne(decisionRequest),
      ]);
      now.mockReturnValue(ttl - 1);
      await client.systemOne(decisionRequest);
      expect(fixture.gateway.state).toMatchObject({
        gatewayAttestationRequests: 1,
        modelAttestationRequests: 1,
        metadataModels: [model],
      });
      now.mockReturnValue(ttl);
      await client.systemOne(decisionRequest);
      expect(fixture.gateway.state).toMatchObject({
        gatewayAttestationRequests: 2,
        modelAttestationRequests: 2,
        metadataModels: [model, model],
      });
      expect(fixture.requests).toHaveLength(4);
    },
  );

  test('disables decision attestation caching when the TTL is zero', async () => {
    const fixture = decisionGateway({ tee: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
      attestationCacheTimeToLiveMs: 0,
    });
    await client.systemOne(decisionRequest);
    await client.systemOne(decisionRequest);
    expect(fixture.gateway.state.gatewayAttestationRequests).toBe(2);
    expect(fixture.gateway.state.modelAttestationRequests).toBe(2);
  });

  test.each(['chat', 'systemone'])(
    'shares Chat and decision verification sessions (%s first)',
    async (first) => {
      const fixture = decisionGateway({
        tee: true,
        includeModelPublicKey: true,
      });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const order =
        first === 'chat' ? ['chat', 'systemone'] : ['systemone', 'chat'];
      for (const endpoint of [...order, ...order]) {
        let id: string;
        if (endpoint === 'chat') {
          await client.verify(model);
          const completion = await client.chat.completions.create({
            model,
            messages: [{ role: 'user', content: 'Hello' }],
          });
          id = completion.id;
        } else {
          const result = await client.systemOne(decisionRequest);
          id = result.decisionId;
        }
        const verified = await client.verifyResponse(id);
        if (verified.signatureKind !== 'provider_tee')
          throw new Error('Expected model receipt');
        expect(verified.attestations[0].signer.signingAddress).toBe(
          keyHex(keyPair(2).publicKey),
        );
      }
      expect(fixture.gateway.state.gatewayAttestationRequests).toBe(1);
      expect(fixture.gateway.state.modelAttestationRequests).toBe(1);
      for (const request of fixture.gateway.state.completionRequestsSeen) {
        expect(request.headers.get('x-model-pub-key')).toBe(
          keyHex(keyPair(2).publicKey),
        );
      }
      expect(
        fixture.requests.every(
          (request) =>
            request.headers.get('x-model-pub-key') ===
            keyHex(keyPair(2).publicKey),
        ),
      ).toBe(true);
    },
  );

  test.each([false, true])(
    'clears an in-flight decision (external=%s)',
    async (external) => {
      const fixture = decisionGateway();
      let responseReady!: () => void;
      let resumeResponse!: () => void;
      const ready = new Promise<void>((resolve) => {
        responseReady = resolve;
      });
      const resume = new Promise<void>((resolve) => {
        resumeResponse = resolve;
      });
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(async (input, init) => {
          const response = await fixture.fetch(input, init);
          const url = new URL(
            input instanceof Request ? input.url : input.toString(),
          );
          if (url.pathname === '/v1/systemone') {
            responseReady();
            await resume;
          }
          return response;
        });
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const pending = external
        ? client
            .fetch(new URL('systemone', baseUrl), {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify(decisionRequest),
            })
            .then(async (response) => {
              await response.arrayBuffer();
              return response.headers.get('x-generation-id') ?? '';
            })
        : client.systemOne(decisionRequest).then((result) => result.decisionId);
      await ready;
      client.clearResponseCache();
      resumeResponse();
      await expect(client.verifyResponse(await pending)).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });
      const next = await client.systemOne(decisionRequest);
      await client.verifyResponse(next.decisionId);
      client.clearResponseCache();
    },
  );

  test('expires decision response records using the shared response TTL', async () => {
    const fixture = decisionGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
      responseCacheTimeToLiveMs: 100,
    });
    jest.useFakeTimers({
      doNotFake: ['nextTick', 'setImmediate', 'queueMicrotask'],
    });
    const result = await client.systemOne(decisionRequest);
    const verification = client.verifyResponse(result.decisionId);
    expect(client.verifyResponse(result.decisionId)).toBe(verification);
    await verification;
    jest.advanceTimersByTime(99);
    await expect(
      client.verifyResponse(result.decisionId),
    ).resolves.toMatchObject({
      signatureKind: 'gateway',
    });
    jest.advanceTimersByTime(1);
    await expect(
      client.verifyResponse(result.decisionId),
    ).rejects.toMatchObject({
      failure: { code: 'api.completion_not_found' },
    });
    expect(fixture.signaturePaths).toHaveLength(1);
  });

  test('aborts a stalled decision preflight without cancelling another caller', async () => {
    const fixture = decisionGateway();
    const controller = new AbortController();
    let resume!: () => void;
    const blocked = new Promise<void>((resolve) => {
      resume = resolve;
    });
    let notifyStarted!: () => void;
    const started = new Promise<void>((resolve) => {
      notifyStarted = resolve;
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const request = new Request(input, init);
      if (request.url.includes('/attestation/report')) {
        notifyStarted();
        await blocked;
      }
      return fixture.fetch(request);
    });
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const cancelled = client.systemOne(decisionRequest, {
      signal: controller.signal,
    });
    await started;
    const succeeding = client.systemOne(decisionRequest);
    const reason = new Error('cancelled while waiting for evidence');
    controller.abort(reason);
    try {
      await expect(cancelled).rejects.toBe(reason);
      expect(fixture.requests).toHaveLength(0);
    } finally {
      resume();
    }
    const result = await succeeding;
    await client.verifyResponse(result.decisionId);
    expect(fixture.requests).toHaveLength(1);
    expect(fixture.gateway.state.gatewayAttestationRequests).toBe(1);
  });
});

describe('ECDSA System One', () => {
  afterEach(() => jest.restoreAllMocks());

  test.each(['gateway', 'provider_tee'] as const)(
    'verifies System One %s receipts with ECDSA',
    async (signatureKind) => {
      const gateway = createEcdsaGateway({ signatureKind });
      jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
      const client = new InferenceClient({
        baseUrl,
        apiKey: 'test-token',
        signingAlgo: 'ecdsa',
        e2ee: false,
        gatewayVerification: {
          verifiers: { tdxQuote: gateway.tdxQuoteVerifier },
        },
        modelVerification: {
          verifiers: { tdxQuote: gateway.tdxQuoteVerifier },
        },
      });
      const result = await client.systemOne({
        model,
        state: 'Charged twice',
        questions: {
          billing: { type: 'noul', instructions: 'Is this about billing?' },
        },
      });
      await expect(
        client.verifyResponse(result.decisionId),
      ).resolves.toMatchObject({ signatureKind });
      expect(gateway.state.attestationAlgorithms).toEqual(['ecdsa', 'ecdsa']);
      expect(gateway.state.signatureAlgorithms).toEqual(['ecdsa']);
      expect(gateway.state.completionHeaders[0].get('x-model-pub-key')).toBe(
        modelPublicKey,
      );
      expect(
        gateway.state.completionHeaders[0].get('x-signing-algo'),
      ).toBeNull();
    },
  );
});
