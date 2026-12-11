import retryCases from '../../test-fixtures/inference-retry.json';
import { InferenceClient } from '../src';
import { retryInference } from '../src/core/retry';
import {
  baseUrl,
  createTestGateway,
  createSignatureFetch,
  inferenceClientOptions,
  model,
} from './inference-client-fixtures';
import { officialRequest } from './systemone-fixtures';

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
      client.fetch(new URL('chat/completions', baseUrl), {
        method: 'POST',
        signal: controller.signal,
        body: JSON.stringify({ model, messages: [] }),
      }),
    ).rejects.toMatchObject({ name: 'AbortError' });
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
      const call =
        endpoint === 'systemone'
          ? client.systemOne(
              officialRequest,
              override === undefined
                ? undefined
                : { retry: { maxRetries: override } },
            )
          : endpoint === 'messages'
            ? client.messages.create(
                {
                  stream,
                  model,
                  messages: [{ role: 'user', content: 'Hello' }],
                  max_tokens: 128,
                },
                options,
              )
            : endpoint === 'responses'
              ? client.responses.create(
                  { model, stream, input: 'Hello' },
                  options,
                )
              : client.chat.completions.create(
                  {
                    stream,
                    model,
                    messages: [{ role: 'user', content: 'Hello' }],
                  },
                  options,
                );
      await expect(call).rejects.toMatchObject({ status: 503 });
      expect(inferenceRequests).toBe(sends);
    },
  );
});
