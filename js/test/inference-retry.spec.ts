import retryCases from '../../test-fixtures/inference-retry.json';
import { anthropic, InferenceClient, openai, typesafe } from '../src/browser';
import { retryRequest } from '../src/transport/retry';
import {
  createSignatureFetch,
  createTestGateway,
  inferenceClientOptions,
  model,
} from './inference-client-fixtures';
import { decisionResponse, officialRequest } from './systemone-fixtures';

describe('inference retry', () => {
  test.each(['chat/completions', 'messages', 'responses'])(
    'empty %s response fails without replay',
    async (endpoint) => {
      const gateway = createTestGateway();
      let sent = 0;
      const fetch = jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(async (input, init) => {
          const request = new Request(input, init);
          if (new URL(request.url).pathname !== `/v1/${endpoint}`)
            return gateway.fetch(request);
          sent++;
          return new Response(null, { status: 204 });
        });
      try {
        const options = inferenceClientOptions(gateway);
        const client = new InferenceClient({
          ...options,
          maxRetries: 2,
          e2ee: false,
        });
        await expect(
          client.fetch(new URL(endpoint, options.baseUrl), {
            method: 'POST',
            body: JSON.stringify({ model }),
            headers: { 'content-type': 'application/json' },
          }),
        ).rejects.toMatchObject({ failure: { code: 'api.invalid_response' } });
        expect(sent).toBe(1);
        expect(gateway.state.modelAttestationRequests).toBe(1);
      } finally {
        fetch.mockRestore();
      }
    },
  );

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
    'client.fetch $scenario: sends $sends times for $failure',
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
      const response = await client.fetch(
        new URL('chat/completions', client.getBaseUrl()),
        {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            model,
            messages: [{ role: 'user', content: 'Hello' }],
          }),
        },
      );
      if (sends === 1) expect(response.status).toBe(failure);
      else {
        const { id } = await response.json();
        await expect(client.verifyResponse(id)).resolves.toMatchObject({ id });
      }
      expect(count).toBe(sends);
    },
  );

  test.each(['chat/completions', 'messages', 'systemone'])(
    'public timeout resets for each %s send and stops at the retry limit',
    async (endpoint) => {
      let sends = 0;
      let timeouts = 0;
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
                  timeouts++;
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
              : { id: 'timeout-receipt' },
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
      await client.verifyDeployment(model);
      const options = { timeout: 300 };
      const call = () => {
        switch (endpoint) {
          case 'chat/completions':
            return client.chat.completions.create(
              { model, messages: [] },
              options,
            );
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
      expect(timeouts).toBe(1);
      sends = 0;
      alwaysTimeout = true;
      const connectionError =
        endpoint === 'systemone'
          ? typesafe.APIConnectionError
          : endpoint === 'messages'
            ? anthropic.APIConnectionError
            : openai.APIConnectionError;
      await expect(call()).rejects.toBeInstanceOf(connectionError);
      expect(sends).toBe(2);
      expect(timeouts).toBe(3);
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

  function unavailable() {
    return new Response(null, {
      status: 503,
      headers: { 'retry-after-ms': '1' },
    });
  }

  test('disabling Chat retries preserves independent preflight and signature retries', async () => {
    const gateway = createTestGateway();
    const fetch = createSignatureFetch(gateway);
    const sends: Record<string, number> = {};
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const request = new Request(input, init);
      const url = new URL(request.url);
      const path =
        url.pathname + (url.searchParams.has('model') ? '?model' : '');
      sends[path] = (sends[path] ?? 0) + 1;
      if (request.method === 'GET' && sends[path] === 1) return unavailable();
      return fetch(request);
    });
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      maxRetries: 1,
    });
    const { id } = await client.chat.completions.create(
      { model, messages: [{ role: 'user', content: 'Hello' }] },
      { maxRetries: 0 },
    );
    await expect(client.verifyResponse(id)).resolves.toMatchObject({ id });
    expect(sends).toEqual({
      '/v1/attestation/report': 2,
      [`/v1/model/${model}`]: 2,
      '/v1/attestation/report?model': 2,
      '/v1/chat/completions': 1,
      [`/v1/signature/${id}`]: 2,
    });
  });

  test('Chat retries do not restart an exhausted preflight', async () => {
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async () => unavailable());
    const client = new InferenceClient({
      ...inferenceClientOptions(createTestGateway()),
      maxRetries: 1,
    });
    await expect(
      client.chat.completions.create(
        { model, messages: [] },
        { maxRetries: 2 },
      ),
    ).rejects.toMatchObject({
      cause: {
        failure: {
          code: 'api.http_status',
          details: { resource: 'gateway_attestation', status: 503 },
        },
      },
    });
    expect(fetch).toHaveBeenCalledTimes(2);
  });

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
      const call = retryRequest(3, new AbortController().signal, async () => {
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
      return unavailable();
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

  afterEach(() => jest.restoreAllMocks());
  test.each(retryCases.send_counts)(
    '$endpoint (stream=$stream) sends $sends requests (client=$client, override=$request)',
    async ({
      endpoint,
      stream,
      client: clientCount,
      request: override,
      sends,
    }) => {
      const gateway = createTestGateway();
      const bodies: string[] = [];
      let signatureRequests = 0;
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(async (input, init) => {
          const request = new Request(input, init);
          const { pathname } = new URL(request.url);
          if (pathname.startsWith('/v1/signature/')) signatureRequests++;
          if (pathname === `/v1/${endpoint}`) {
            bodies.push(await request.text());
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
        maxRetries: clientCount ?? undefined,
      });
      const options = { maxRetries: override ?? undefined };
      const call = () => {
        switch (endpoint) {
          case 'systemone':
            return client.systemOne(
              officialRequest,
              override === null
                ? undefined
                : { retry: { maxRetries: override } },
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
          case 'embeddings':
            return client.embeddings.create({ model, input: 'Hello' }, options);
          case 'chat/completions':
            return client.chat.completions.create(
              { stream, model, messages: [{ role: 'user', content: 'Hello' }] },
              options,
            );
          default:
            throw new Error(`Unknown retry route ${endpoint}`);
        }
      };
      await expect(call()).rejects.toMatchObject({ status: 503 });
      expect(bodies).toHaveLength(sends);
      expect(new Set(bodies).size).toBe(1);
      expect(gateway.state.gatewayAttestationRequests).toBe(1);
      expect(gateway.state.metadataModels).toEqual([model]);
      expect(gateway.state.modelAttestationModels).toEqual([model]);
      expect(signatureRequests).toBe(0);
    },
  );
});
