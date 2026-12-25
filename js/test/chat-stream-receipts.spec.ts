import { Buffer } from 'node:buffer';
import { setImmediate as nextTurn } from 'node:timers/promises';
import streamCases from '../../test-fixtures/stream-receipts.json';
import { InferenceClient, openai } from '../src/browser';
import {
  baseUrl,
  chatRequest,
  createSignatureFetch,
  createTestGateway,
  inferenceClientOptions,
  isChatCompletionRequest,
  model,
  signedChatResponse,
  signedStreamTail,
  streamResponse,
  v4ChatStream,
} from './inference-client-fixtures';

describe('streaming Chat receipts', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  const firstChatChunk = 'data: {"id":"chat-1","choices":[]}\n\n';

  const providerErrorFrame =
    'event: error\ndata: {"type":"error","error":{"message":"from-provider"}}\n\n';

  test('cancelling a buffered Chat stream before its terminal event prevents verification', async () => {
    const fixture = signedChatResponse(
      Buffer.from(`${firstChatChunk}${firstChatChunk}data: [DONE]\n\n`),
    );
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const stream = await client.chat.completions.create({
      model,
      messages: [],
      stream: true,
    });
    for await (const event of stream) {
      expect(event.id).toBe('chat-1');
      break;
    }
    await expect(client.verifyResponse('chat-1')).rejects.toBeDefined();
    expect(fixture.signatureCalls()).toBe(0);
  });

  test.each(['before', 'after'])(
    'aborting raw Chat %s the buffered terminal record respects the receipt boundary',
    async (when) => {
      const fixture = signedChatResponse(
        Buffer.from(`${firstChatChunk}${firstChatChunk}data: [DONE]\n\n`),
      );
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const controller = new AbortController();
      const response = await client.fetch(`${baseUrl}chat/completions`, {
        ...chatRequest({ messages: [], stream: true }),
        signal: controller.signal,
      });
      if (!response.body) throw new Error('Expected a Chat stream');
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      expect(decoder.decode((await reader.read()).value)).toBe(firstChatChunk);
      await nextTurn();
      if (when === 'before') {
        controller.abort();
        await nextTurn();
        const aborted = { name: 'AbortError' };
        await expect(client.verifyResponse('chat-1')).rejects.toMatchObject(
          aborted,
        );
        await expect(reader.read()).rejects.toMatchObject(aborted);
        expect(fixture.signatureCalls()).toBe(0);
        return;
      }
      expect(decoder.decode((await reader.read()).value)).toBe(firstChatChunk);
      expect(decoder.decode((await reader.read()).value)).toBe(
        'data: [DONE]\n\n',
      );
      controller.abort();
      expect((await reader.read()).done).toBe(true);
      await expect(client.verifyResponse('chat-1')).resolves.toMatchObject({
        id: 'chat-1',
      });
      expect(fixture.signatureCalls()).toBe(1);
    },
  );

  test('Chat preserves a provider error delivered in the same chunk as the first ID', async () => {
    const fixture = signedChatResponse(
      Buffer.from(firstChatChunk + providerErrorFrame),
    );
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
      maxRetries: 1,
    });
    const stream = await client.chat.completions.create({
      model,
      messages: [],
      stream: true,
    });
    const iterator = stream[Symbol.asyncIterator]();
    expect((await iterator.next()).value.id).toBe('chat-1');
    const next = iterator.next();
    await expect(next).rejects.toBeInstanceOf(openai.APIError);
    await expect(next).rejects.toThrow('from-provider');
    await expect(client.verifyResponse('chat-1')).rejects.toMatchObject({
      failure: { code: 'api.invalid_response' },
    });
    expect(fixture.sends()).toBe(1);
    expect(fixture.signatureCalls()).toBe(0);
  });

  const heartbeat = ': keep-alive\n\n';

  const malformed = 'data: not-json\n\n';

  test.each(
    [false, true].flatMap((e2ee) =>
      [
        {
          name: 'provider error',
          parts: [heartbeat + firstChatChunk + providerErrorFrame],
          provider: true,
        },
        {
          name: 'malformed JSON in one chunk',
          parts: [heartbeat + firstChatChunk + malformed],
          provider: false,
        },
        {
          name: 'malformed JSON in separate chunks',
          parts: [heartbeat, firstChatChunk, malformed],
          provider: false,
        },
      ].map((c) => ({ ...c, e2ee })),
    ),
  )(
    'Chat drains valid records and cancels the source on $name (E2EE=$e2ee)',
    async ({ parts, provider, e2ee }) => {
      const wire = Buffer.from(parts.join(''));
      const cancelled = jest.fn();
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          for (const part of parts) controller.enqueue(Buffer.from(part));
        },
        cancel: cancelled,
      });
      const fixture = signedChatResponse(wire, 'text/event-stream', body);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee,
        e2eeVersion: 3,
        maxRetries: 1,
      });
      const response = await client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [], stream: true }),
      );
      if (!response.body) throw new Error('Expected a Chat stream');
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      expect(decoder.decode((await reader.read()).value)).toBe(heartbeat);
      expect(decoder.decode((await reader.read()).value)).toBe(firstChatChunk);
      if (provider)
        expect(decoder.decode((await reader.read()).value)).toBe(
          providerErrorFrame,
        );
      await expect(reader.read()).rejects.toMatchObject({
        failure: { code: 'api.invalid_response' },
      });
      await expect(client.verifyResponse('chat-1')).rejects.toMatchObject({
        failure: { code: 'api.invalid_response' },
      });
      expect(cancelled).toHaveBeenCalledTimes(1);
      expect(fixture.sends()).toBe(1);
      expect(fixture.signatureCalls()).toBe(0);
    },
  );

  test.each(
    streamCases.chat.filter(
      ({ name }) => name === 'invalid_json' || name === 'malformed_error',
    ),
  )(
    'Chat stream reports $name after its first ID',
    async ({ ending, error }) => {
      let source!: ReadableStreamDefaultController<Uint8Array>;
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          source = controller;
        },
      });
      const fixture = signedChatResponse(
        Buffer.from(firstChatChunk + ending),
        'text/event-stream',
        body,
      );
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const stream = await client.chat.completions.create({
        model,
        messages: [],
        stream: true,
      });
      const iterator = stream[Symbol.asyncIterator]();
      source.enqueue(Buffer.from(firstChatChunk));
      expect((await iterator.next()).value.id).toBe('chat-1');
      source.enqueue(Buffer.from(ending));
      await expect(iterator.next()).rejects.toMatchObject({
        failure: { code: error },
      });
      await expect(client.verifyResponse('chat-1')).rejects.toMatchObject({
        failure: { code: error },
      });
      expect(fixture.sends()).toBe(1);
      expect(fixture.signatureCalls()).toBe(0);
    },
  );

  test.each(streamCases.chat)(
    'inference retry: Chat stream receipt: $name',
    async ({ ending, error }) => {
      const wire = Buffer.from(firstChatChunk + ending);
      const fixture = signedChatResponse(wire);
      for (const e2ee of [false, true]) {
        const client = new InferenceClient({
          ...inferenceClientOptions(fixture.gateway),
          maxRetries: 1,
          e2ee,
        });
        const response = await client.fetch(
          `${baseUrl}chat/completions`,
          chatRequest({ messages: [], stream: true }),
        );
        if (error === null) {
          expect(await response.text()).not.toContain('data: not-json');
          await expect(client.verifyResponse('chat-1')).resolves.toMatchObject({
            id: 'chat-1',
          });
        } else {
          await expect(response.arrayBuffer()).rejects.toMatchObject({
            failure: { code: error },
          });
          await expect(client.verifyResponse('chat-1')).rejects.toMatchObject({
            failure: { code: error },
          });
        }
        await expect(client.verifyResponse('other')).rejects.toMatchObject({
          failure: { code: 'api.completion_not_found' },
        });
        client.clearResponseCache();
      }
      expect(fixture.signatureCalls()).toBe(error === null ? 2 : 0);
      expect(fixture.sends()).toBe(2);
    },
  );

  test.each(streamCases.chat_v4)(
    'v4 stream after authenticated ID: $name',
    async ({ name, event, error }) => {
      const fixture = signedChatResponse((request, body) =>
        v4ChatStream(request, body, event),
      );
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2eeVersion: 4,
        maxRetries: 1,
      });
      const response = await client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [], stream: true }),
      );
      if (!response.body) throw new Error('Expected a Chat stream');
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      expect(decoder.decode((await reader.read()).value)).toBe(firstChatChunk);
      if (error === null || name === 'provider_error') {
        expect(decoder.decode((await reader.read()).value)).toBe(
          `data: ${JSON.stringify(event)}\n\n`,
        );
      }
      if (error === null) {
        expect(decoder.decode((await reader.read()).value)).toBe(
          'data: [DONE]\n\n',
        );
        expect((await reader.read()).done).toBe(true);
        await expect(client.verifyResponse('chat-1')).resolves.toMatchObject({
          id: 'chat-1',
        });
      } else {
        const failure = { failure: { code: error } };
        await expect(reader.read()).rejects.toMatchObject(failure);
        await expect(client.verifyResponse('chat-1')).rejects.toMatchObject(
          failure,
        );
      }
      await expect(client.verifyResponse('other')).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });
      expect(fixture.sends()).toBe(1);
      expect(fixture.signatureCalls()).toBe(error === null ? 1 : 0);
    },
  );

  test('rejects the Chat receipt when the signed stream fails decryption', async () => {
    const wire = Buffer.from(
      'data: {"id":"chat-1","choices":[]}\n\ndata: {"id":"chat-1","choices":[{"delta":{"content":"invalid"}}]}\n\ndata: [DONE]\n\n',
    );
    const fixture = signedChatResponse(wire);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: true,
      maxRetries: 2,
    });
    const response = await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [], stream: true }),
    );
    await expect(response.arrayBuffer()).rejects.toMatchObject({
      failure: { code: 'e2ee.decryption_failed' },
    });
    await expect(client.verifyResponse('chat-1')).rejects.toMatchObject({
      failure: { code: 'e2ee.decryption_failed' },
    });
    expect(fixture.sends()).toBe(1);
    expect(fixture.signatureCalls()).toBe(0);
  });

  test.each([false, true])(
    'Chat delivers [DONE] after capturing the signed tail (E2EE=%s)',
    async (e2ee) => {
      const prefix = Buffer.from(
        'data: {"id":"chat-1","choices":[]}\n\ndata: [DONE]\n\n',
      );
      let source!: ReadableStreamDefaultController<Uint8Array>;
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          source = controller;
          source.enqueue(prefix);
        },
      });
      const fixture = signedChatResponse(
        Buffer.concat([prefix, signedStreamTail]),
        'text/event-stream',
        body,
      );
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee,
      });
      const stream = await client.chat.completions.create({
        model,
        messages: [],
        stream: true,
      });
      const events = stream[Symbol.asyncIterator]();
      expect((await events.next()).value?.id).toBe('chat-1');
      const finished = events.next();
      try {
        const nextTurn = new Promise((resolve) =>
          setImmediate(resolve, 'waiting'),
        );
        expect(await Promise.race([finished, nextTurn])).toBe('waiting');
      } finally {
        source.enqueue(signedStreamTail);
        source.close();
      }
      expect((await finished).done).toBe(true);
      await expect(client.verifyResponse('chat-1')).resolves.toMatchObject({
        id: 'chat-1',
      });
      expect(fixture.signatureCalls()).toBe(1);
    },
  );

  test.each(['chat/completions', 'responses'])(
    'rejects %s [DONE] without an ID before exposing it',
    async (endpoint) => {
      const gateway = createTestGateway();
      const payload =
        endpoint === 'responses'
          ? { response: { id: 'late-id' } }
          : { id: 'late-id' };
      const records = [
        'data: [DONE]\n\n',
        `data: ${JSON.stringify(payload)}\n\n`,
      ];
      jest.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
        const request = new Request(input, init);
        return new URL(request.url).pathname === `/v1/${endpoint}`
          ? Promise.resolve(streamResponse(records))
          : gateway.fetch(request);
      });
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee: false,
      });
      const response = await client.fetch(
        `${baseUrl}${endpoint}`,
        chatRequest({ messages: [], input: 'Hello', stream: true }),
      );
      await expect(response.body?.getReader().read()).rejects.toMatchObject({
        failure: { code: 'api.invalid_response' },
      });
      await expect(client.verifyResponse('late-id')).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });
    },
  );

  async function pauseAfterFirstEvent(separator: string) {
    const gateway = createTestGateway({ streamRecordSeparators: [separator] });
    const providerFetch = createSignatureFetch(gateway);
    let resume!: () => void;
    const ready = new Promise<void>((resolve) => {
      resume = resolve;
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const response = await providerFetch(input, init);
      if (!isChatCompletionRequest(input)) return response;
      let chunks = 0;
      return new Response(
        response.body?.pipeThrough(
          new TransformStream<Uint8Array, Uint8Array>({
            async transform(chunk, controller) {
              // The fixture splits its first event into two transport chunks.
              if (chunks++ === 2) await ready;
              controller.enqueue(chunk);
            },
          }),
        ),
        { headers: response.headers },
      );
    });
    const client = new InferenceClient(inferenceClientOptions(gateway));
    const stream = await client.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'hello' }],
      stream: true,
    });
    const iterator = stream[Symbol.asyncIterator]();
    const first = await iterator.next();
    expect(first.value?.choices[0]?.delta.content).toBe('hello ');
    async function finish() {
      resume();
      expect((await iterator.next()).value?.choices[0]?.delta.content).toBe(
        'client',
      );
      expect((await iterator.next()).done).toBe(true);
    }
    return { client, finish };
  }

  test.each(['\n\n', '\r\n\r\n'])(
    'registers the first SSE event ending in %j before the next event arrives',
    async (separator) => {
      const { client, finish } = await pauseAfterFirstEvent(separator);
      const verification = expect(
        client.verifyResponse('chatcmpl-stream'),
      ).resolves.toMatchObject({
        id: 'chatcmpl-stream',
        signatureKind: 'provider_tee',
      });
      await finish();
      await verification;
    },
  );

  test('finishing a stream does not restore a cleared receipt', async () => {
    const { client, finish } = await pauseAfterFirstEvent('\n\n');
    client.clearResponseCache();
    await finish();
    await expect(
      client.verifyResponse('chatcmpl-stream'),
    ).rejects.toMatchObject({
      failure: { code: 'api.completion_not_found' },
    });
  });
});
