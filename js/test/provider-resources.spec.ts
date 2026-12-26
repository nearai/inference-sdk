import { InferenceClient } from '../src/browser';
import { resolveCloudApiOptions } from '../src/cloud-api/connection';
import { createAnthropicResources } from '../src/providers/anthropic';
import { createOpenAiResources } from '../src/providers/openai';
import {
  baseUrl,
  createTestGateway,
  inferenceClientOptions,
  jsonResponse,
  model,
} from './inference-client-fixtures';

afterEach(() => jest.restoreAllMocks());

test.each(['chat', 'messages'])(
  '%s retries preserve lazy response parsing and the successful request ID',
  async (endpoint) => {
    const success = jsonResponse({ id: 'result', content: [], choices: [] });
    const idHeader = endpoint === 'messages' ? 'request-id' : 'x-request-id';
    success.headers.set(idHeader, 'successful-request');
    const send = jest
      .fn(async () => success)
      .mockResolvedValueOnce(
        new Response(null, { status: 503, headers: { 'retry-after-ms': '1' } }),
      );
    const cloud = resolveCloudApiOptions({ baseUrl, maxRetries: 1 });
    const startRequest = jest.fn(() => send);
    const provider = { cloud, startRequest, jsonReceiptId: jest.fn() };
    const call =
      endpoint === 'messages'
        ? createAnthropicResources(provider).messages.create({
            model,
            messages: [],
            max_tokens: 1,
          })
        : createOpenAiResources(provider).chat.completions.create({
            model,
            messages: [],
          });
    const raw = await call.asResponse();
    expect(raw.bodyUsed).toBe(false);
    const { data, request_id } = await call.withResponse();
    expect(data.id).toBe('result');
    expect(request_id).toBe('successful-request');
    expect(startRequest).toHaveBeenCalledTimes(1);
    expect(send).toHaveBeenCalledTimes(2);
  },
);

test.each([undefined, 'gateway-key'])(
  'forwards native headers and uses only configured Gateway authentication (apiKey=%s)',
  async (apiKey) => {
    jest.replaceProperty(process, 'env', {
      OPENAI_ORG_ID: 'unrelated-org',
      OPENAI_PROJECT_ID: 'unrelated-project',
      OPENAI_API_KEY: 'other-provider',
      ANTHROPIC_API_KEY: 'other-provider',
      OPENAI_CUSTOM_HEADERS:
        'X-OpenAI-Default: native\nAuthorization: Bearer other\nX-API-Key: other\nApi-Key: other',
      ANTHROPIC_CUSTOM_HEADERS:
        'X-Anthropic-Default: native\nAuthorization: Bearer other\nX-API-Key: other\nApi-Key: other',
    });
    const gateway = createTestGateway();
    const sent: Request[] = [];
    const retried = new Set<string>();
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const request = new Request(input, init);
      if (request.method !== 'POST') return gateway.fetch(request);
      sent.push(request);
      if (!retried.has(request.url)) {
        retried.add(request.url);
        return new Response(null, {
          status: 503,
          headers: { 'retry-after-ms': '1' },
        });
      }
      return jsonResponse({
        id: `response-${sent.length}`,
        type: 'message',
        content: [],
        choices: [],
      });
    });
    const defaults = inferenceClientOptions(gateway);
    const client = new InferenceClient({
      ...defaults,
      apiKey,
      maxRetries: 1,
      headers: { ...defaults.headers, 'x-client': 'configured' },
      e2ee: false,
    });
    const options = { headers: { 'x-request': 'explicit' } };
    await client.chat.completions.create({ model, messages: [] }, options);
    await client.responses.create({ model, input: 'hello' }, options);
    await client.messages.create(
      { model, max_tokens: 1, messages: [] },
      options,
    );

    expect(sent).toHaveLength(6);
    for (const { url, headers } of sent) {
      const messages = url.endsWith('/messages');
      expect(headers.get('authorization')).toBe(
        apiKey ? 'Bearer gateway-key' : null,
      );
      expect(headers.has('x-api-key')).toBe(false);
      expect(headers.has('api-key')).toBe(false);
      expect(headers.get('x-client')).toBe('configured');
      expect(headers.get('x-request')).toBe('explicit');
      expect(headers.has('openai-organization')).toBe(false);
      expect(headers.has('openai-project')).toBe(false);
      expect(headers.get('x-openai-default')).toBe(messages ? null : 'native');
      expect(headers.get('x-anthropic-default')).toBe(
        messages ? 'native' : null,
      );
    }
  },
);
