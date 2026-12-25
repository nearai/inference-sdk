import { APIUserAbortError } from 'openai';
import retryCases from '../../test-fixtures/inference-retry.json';
import { ant, InferenceClient, openai, typesafe } from '../src';
import { retryInference } from '../src/core/retry';
import {
  createSignatureFetch,
  createTestGateway,
  inferenceClientOptions,
  model,
} from './inference-client-fixtures';
import { decisionResponse, officialRequest } from './systemone-fixtures';

describe('inference retry', () => {
  const cases: {
    scenario: string;
    failure: number | Error;
    headers: HeadersInit;
    sends: number;
  }[] = retryCases.http_decisions.map(({ status, headers, sends }) => ({
    scenario: 'HTTP decision',
    failure: status,
    headers: new Headers(Object.entries(headers)),
    sends,
  }));
  test.each([
    ...cases,
    {
      scenario: 'transport failure: disconnect',
      failure: new TypeError('fetch failed'),
      headers: {},
      sends: 2,
    },
    {
      scenario: 'transport failure: timeout',
      failure: new TypeError('fetch failed', {
        cause: Object.assign(new Error('headers timed out'), {
          code: 'UND_ERR_HEADERS_TIMEOUT',
        }),
      }),
      headers: {},
      sends: 2,
    },
  ])(
    '$scenario: sends $sends times for $failure',
    async ({ failure, headers, sends }) => {
      const gateway = createTestGateway();
      const fetch = createSignatureFetch(gateway);
      let count = 0;
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(async (input, init) => {
          const request = new Request(input, init);
          if (
            new URL(request.url).pathname === '/v1/chat/completions' &&
            ++count === 1
          ) {
            if (typeof failure !== 'number') throw failure;
            return new Response(null, { status: failure, headers });
          }
          return fetch(request);
        });
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee: false,
        maxRetries: 1,
      });
      const call = client.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'Hello' }],
      });
      if (sends === 1)
        await expect(call).rejects.toMatchObject({ status: failure });
      else {
        const result = await call;
        await expect(client.verifyResponse(result.id)).resolves.toMatchObject({
          id: result.id,
        });
      }
      expect(count).toBe(sends);
    },
  );

  test.each([
    'chat/completions',
    'embeddings',
    'images/generations',
    'responses',
    'messages',
    'systemone',
  ])(
    'public timeout resets for each %s send and stops at the retry limit',
    async (endpoint) => {
      let sends = 0;
      let alwaysTimeout = false;
      const gateway = createTestGateway();
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(async (input, init) => {
          const request =
            input instanceof Request && !init
              ? input
              : new Request(input, init);
          if (new URL(request.url).pathname !== `/v1/${endpoint}`)
            return gateway.fetch(request);
          sends++;
          if (alwaysTimeout || sends === 1) {
            // No response headers arrive. Only the real provider timeout can end this send.
            return new Promise<Response>((_resolve, reject) => {
              request.signal.throwIfAborted();
              const watchdog = setTimeout(
                () => reject(new Error(`Missing abort for ${request.url}`)),
                3000,
              );
              request.signal.addEventListener(
                'abort',
                () => {
                  clearTimeout(watchdog);
                  reject(request.signal.reason);
                },
                { once: true },
              );
            });
          }
          return Response.json(
            endpoint === 'systemone'
              ? decisionResponse
              : endpoint === 'embeddings'
                ? { id: 'timeout-receipt', data: [{ embedding: [1, 2] }] }
                : { id: 'timeout-receipt', data: [{ b64_json: 'AQID' }] },
            {
              headers: { 'x-generation-id': 'timeout-receipt' },
            },
          );
        });
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        maxRetries: 1,
        e2ee: false,
      });
      await client.verify(model);
      const options = { timeout: 300 };
      const call = () => {
        switch (endpoint) {
          case 'chat/completions':
            return client.chat.completions.create(
              { model, messages: [] },
              options,
            );
          case 'embeddings':
            return client.embeddings.create({ model, input: 'Hello' }, options);
          case 'images/generations':
            return client.images.generate(
              { model, prompt: 'A sailboat' },
              options,
            );
          case 'responses':
            return client.responses.create({ model, input: 'Hello' }, options);
          case 'messages':
            return client.messages.create(
              {
                model,
                max_tokens: 8,
                messages: [{ role: 'user', content: 'Hello' }],
              },
              options,
            );
          default:
            return client.systemOne(officialRequest, options);
        }
      };
      const { response } = await call().withResponse();
      expect(response.headers.get('x-generation-id')).toBe('timeout-receipt');
      expect(sends).toBe(2);
      sends = 0;
      alwaysTimeout = true;
      const timeoutError =
        endpoint === 'systemone'
          ? typesafe.APITimeoutError
          : endpoint === 'messages'
            ? ant.APIConnectionTimeoutError
            : openai.APIConnectionTimeoutError;
      await expect(call()).rejects.toBeInstanceOf(timeoutError);
      expect(sends).toBe(2);
    },
  );

  test.each(['signal', 'fetchOptions.signal'])(
    'caller %s cancels native backoff without waiting for the error body',
    async (source) => {
      const gateway = createTestGateway();
      const controller = new AbortController();
      let sends = 0;
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(async (input, init) => {
          const request = new Request(input, init);
          if (new URL(request.url).pathname !== '/v1/chat/completions')
            return gateway.fetch(request);
          sends++;
          return new Response(
            new ReadableStream({
              cancel() {
                setTimeout(() => controller.abort(), 5);
              },
            }),
            { status: 429, headers: { 'retry-after': '120' } },
          );
        });
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee: false,
        maxRetries: 1,
      });
      // The locked OpenAI client composes signals provided through either option.
      const options =
        source === 'signal'
          ? { signal: controller.signal }
          : { fetchOptions: { signal: controller.signal } };
      await expect(
        client.chat.completions.create(
          { model, messages: [] },
          options as openai.OpenAI.RequestOptions,
        ),
      ).rejects.toBeInstanceOf(openai.APIUserAbortError);
      expect(sends).toBe(1);
    },
    4000,
  );

  test('Gateway encrypted Chat', async () => {
    const gateway = createTestGateway();
    const fetch = createSignatureFetch(gateway);
    const keys: (string | null)[] = [];
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const request = new Request(input, init);
      if (new URL(request.url).pathname === '/v1/chat/completions') {
        keys.push(request.headers.get('x-client-pub-key'));
        if (keys.length === 1)
          return new Response(null, {
            status: 429,
            headers: { 'retry-after-ms': '1' },
          });
      }
      return fetch(request);
    });
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      e2ee: true,
      maxRetries: 1,
    });
    const result = await client.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'Hello' }],
    });
    expect(gateway.state.decryptedRequestContent).toEqual(['Hello']);
    expect(keys).toHaveLength(2);
    expect(keys.every(Boolean)).toBe(true);
    expect(keys[0]).not.toBe(keys[1]);
    await expect(client.verifyResponse(result.id)).resolves.toMatchObject({
      id: result.id,
    });
  });

  test('server delay and exponential backoff', async () => {
    jest.useFakeTimers();
    try {
      const times: number[] = [];
      const call = retryInference(3, new AbortController().signal, async () => {
        times.push(Date.now());
        return {
          response: new Response(null, {
            status: times.length === 4 ? 200 : 503,
            headers: times.length === 1 ? { 'retry-after-ms': '25' } : {},
          }),
        };
      });
      await jest.runAllTimersAsync();
      expect((await call).response.status).toBe(200);
      const delays = times.slice(1).map((time, i) => time - times[i]);
      expect(delays[0]).toBe(25);
      for (const [delay, base] of [
        [delays[1], 1000],
        [delays[2], 2000],
      ]) {
        expect(delay).toBeGreaterThanOrEqual(base * 0.75);
        expect(delay).toBeLessThanOrEqual(base);
      }
    } finally {
      jest.useRealTimers();
    }
  });

  test('concurrent limits', async () => {
    const gateway = createTestGateway();
    const sends = new Map<string, number>();
    let release = () => {};
    const started = new Promise<void>((resolve) => {
      release = resolve;
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const request = new Request(input, init);
      if (new URL(request.url).pathname !== '/v1/chat/completions')
        return gateway.fetch(request);
      const tag = request.headers.get('x-test-call') ?? '';
      sends.set(tag, (sends.get(tag) ?? 0) + 1);
      if (sends.size === 2) release();
      await started;
      return new Response(null, {
        status: 503,
        headers: { 'retry-after-ms': '1' },
      });
    });
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      e2ee: false,
    });
    await Promise.all(
      [0, 2].map((count) =>
        expect(
          client.chat.completions.create(
            { model, messages: [] },
            { maxRetries: count, headers: { 'x-test-call': String(count) } },
          ),
        ).rejects.toMatchObject({ status: 503 }),
      ),
    );
    expect(Object.fromEntries(sends)).toEqual({ '0': 1, '2': 3 });
  });

  test('cancel during Retry-After', async () => {
    const gateway = createTestGateway();
    const controller = new AbortController();
    let sends = 0;
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const request = new Request(input, init);
      if (new URL(request.url).pathname !== '/v1/chat/completions')
        return gateway.fetch(request);
      sends++;
      return new Response(
        new ReadableStream({
          cancel() {
            setTimeout(() => controller.abort(), 0);
          },
        }),
        { status: 429, headers: { 'retry-after': '120' } },
      );
    });
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      maxRetries: 2,
    });
    await expect(
      client.chat.completions.create(
        { model, messages: [] },
        { signal: controller.signal },
      ),
    ).rejects.toBeInstanceOf(APIUserAbortError);
    expect(sends).toBe(1);
  });
  afterEach(() => jest.restoreAllMocks());
  test.each(
    retryCases.routes.flatMap(({ endpoint, stream }) =>
      retryCases.send_counts.map(({ client, request, sends }) => ({
        endpoint,
        stream,
        clientCount: client ?? undefined,
        override: request ?? undefined,
        sends,
      })),
    ),
  )(
    'send count: $endpoint (stream=$stream) sends $sends requests (client=$clientCount, override=$override)',
    async ({ endpoint, stream, clientCount, override, sends }) => {
      const gateway = createTestGateway();
      let inferenceRequests = 0;
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(async (input, init) => {
          const request = new Request(input, init);
          if (new URL(request.url).pathname === `/v1/${endpoint}`) {
            inferenceRequests++;
            return new Response('{"error":{"message":"fixture failure"}}', {
              status: 503,
              headers: {
                'content-type': 'application/json',
                'retry-after-ms': '1',
              },
            });
          }
          return gateway.fetch(request);
        });
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee: false,
        maxRetries: clientCount,
      });
      const options = { timeout: 10_000, maxRetries: override };
      const call = () => {
        switch (endpoint) {
          case 'systemone':
            return client.systemOne(
              officialRequest,
              override === undefined
                ? undefined
                : { retry: { maxRetries: override } },
            );
          case 'embeddings':
            return client.embeddings.create({ model, input: 'Hello' }, options);
          case 'images/generations':
            return client.images.generate(
              { model, prompt: 'A sailboat' },
              options,
            );
          case 'messages':
            return client.messages.create(
              {
                stream,
                model,
                messages: [{ role: 'user', content: 'Hello' }],
                max_tokens: 128,
              },
              options,
            );
          case 'responses':
            return client.responses.create(
              { model, stream, input: 'Hello' },
              options,
            );
          case 'chat/completions':
            return client.chat.completions.create(
              { stream, model, messages: [{ role: 'user', content: 'Hello' }] },
              options,
            );
          default:
            throw new Error(`Unknown endpoint ${endpoint}`);
        }
      };
      await expect(call()).rejects.toMatchObject({ status: 503 });
      expect(inferenceRequests).toBe(sends);
    },
  );
});
