import invalidRequests from '../../test-fixtures/e2ee-requests.json';
import { decodeInferenceRequest } from '../src/boundaries/inference';
import { prepareE2eeChatRequest, VerificationError } from '../src/browser';
import { NO_ALIASING_HEADER } from '../src/cloud-api/connection';
import {
  buildE2eeFieldAad,
  buildE2eeRequestAad,
  createE2eeClientKeyPair,
  decryptE2eeText,
  encryptE2eeText,
} from '../src/encryption/classical';
import { prepareDecodedRequest } from '../src/encryption/request';
import {
  captureCompletion,
  type RecordExchange,
} from '../src/response/capture';
import type { ClassicalSigningAlgo as SigningAlgo } from '../src/utils/algorithms';

const endpoint = 'https://gateway.test/v1/chat/completions';
// A, é, €, and 🌍 exercise 1-, 2-, 3-, and 4-byte UTF-8 sequences.
const utf8Sample = 'UTF-8: A é € 🌍';
const prompt = {
  model: 'test-model',
  messages: [{ role: 'user', content: utf8Sample }],
};

function createModelKeys(signingAlgo: SigningAlgo = 'ed25519') {
  const keyPair = createE2eeClientKeyPair(signingAlgo);
  const modelKey = { signingAlgo, publicKey: keyPair.publicKey };
  return { modelKey, keyPair };
}

function chatRequest(init: RequestInit = {}): Request {
  return new Request(endpoint, {
    method: 'POST',
    body: JSON.stringify(prompt),
    ...init,
  });
}

function jsonResponse(body: unknown, init: ResponseInit = {}): Response {
  return new Response(JSON.stringify(body), {
    headers: { 'content-type': 'application/json' },
    ...init,
  });
}

describe.each(['ed25519', 'ecdsa'] as const)(
  '%s bare Chat E2EE',
  (signingAlgo) => {
    test('prepares protocol headers and a request that the model can decrypt', async () => {
      const { modelKey, keyPair } = createModelKeys(signingAlgo);
      const controller = new AbortController();
      const original = chatRequest({
        signal: controller.signal,
        headers: {
          authorization: 'Bearer caller-owned',
          'x-caller-header': 'preserved',
          'content-type': 'text/plain',
          'content-length': '1',
          'content-md5': 'original-body-md5',
          digest: 'sha-256=original-body-digest',
          'content-digest': 'sha-256=:original-body-digest:',
          'repr-digest': 'sha-256=:original-representation-digest:',
          'x-signing-algo': 'stale',
          'x-client-pub-key': 'stale',
          'x-model-pub-key': 'stale',
          'x-encryption-version': 'stale',
          'x-encrypt-all-fields': 'false',
          [NO_ALIASING_HEADER]: 'false',
        },
      });
      const prepared = await prepareE2eeChatRequest({
        version: 3,
        request: original,
        modelKey,
      });
      const { headers } = prepared.request;
      expect(prepared.request.url).toBe(endpoint);
      expect(prepared.request.method).toBe('POST');
      expect(headers.get('authorization')).toBe('Bearer caller-owned');
      expect(headers.get('x-caller-header')).toBe('preserved');
      expect(headers.get('content-type')).toBe('application/json');
      expect(headers.get('content-length')).toBeNull();
      for (const name of [
        'content-md5',
        'digest',
        'content-digest',
        'repr-digest',
      ]) {
        expect(headers.has(name)).toBe(false);
      }
      expect(headers.get('x-signing-algo')).toBe(signingAlgo);
      expect(headers.get('x-model-pub-key')).toBe(keyPair.publicKey);
      expect(headers.get('x-client-pub-key')).toHaveLength(
        signingAlgo === 'ecdsa' ? 128 : 64,
      );
      expect(headers.get('x-encryption-version')).toBe('3');
      expect(headers.get('x-encrypt-all-fields')).toBe('true');
      expect(headers.get(NO_ALIASING_HEADER)).toBe('true');

      const encrypted = await prepared.request.json();
      expect(encrypted.model).toBe(prompt.model);
      expect(encrypted.messages[0].role).toBe('user');
      expect(encrypted.messages[0].content).not.toBe(
        prompt.messages[0]?.content,
      );
      expect(
        decryptE2eeText({
          ciphertext: encrypted.messages[0].content,
          clientKeyPair: keyPair,
          field: 'messages[0].content',
          associatedData: buildE2eeFieldAad(
            buildE2eeRequestAad({
              signingAlgo,
              publicKey: headers.get('x-client-pub-key') ?? '',
            }),
            'messages[].content',
          ),
        }),
      ).toBe(prompt.messages[0]?.content);
      expect(await original.json()).toEqual(prompt);
      expect(original.headers.get('content-length')).toBe('1');

      const reason = new Error('Cancel prepared request');
      controller.abort(reason);
      expect(prepared.request.signal.reason.message).toBe(reason.message);
    });

    test('decrypts JSON with the request key and rejects tampered ciphertext', async () => {
      const { modelKey } = createModelKeys(signingAlgo);
      const prepared = await prepareE2eeChatRequest({
        version: 3,
        request: chatRequest(),
        modelKey,
      });
      const clientPublicKey = prepared.request.headers.get('x-client-pub-key');
      if (clientPublicKey === null) throw new Error('Expected client key');
      const ciphertext = encryptE2eeText({
        plaintext: utf8Sample,
        modelKey: { signingAlgo, publicKey: clientPublicKey },
      });
      const body = {
        id: 'chatcmpl-bare',
        choices: [{ message: { role: 'assistant', content: ciphertext } }],
        usage: { total_tokens: 5 },
      };
      const response = await prepared.decryptResponse(
        jsonResponse(body, {
          status: 201,
          statusText: 'Created',
          headers: {
            'content-length': '99999',
            // Fetch has already decoded the HTTP content encoding.
            'content-encoding': 'gzip',
            'content-md5': 'encrypted-body-md5',
            digest: 'sha-256=encrypted-body-digest',
            'content-digest': 'sha-256=:encrypted-body-digest:',
            'repr-digest': 'sha-256=:encrypted-representation-digest:',
            etag: '"encrypted-body"',
            'last-modified': 'Thu, 17 Sep 2026 00:00:00 GMT',
            'x-response-header': 'preserved',
          },
        }),
      );
      expect(response.status).toBe(201);
      expect(response.statusText).toBe('Created');
      expect(response.headers.get('content-length')).toBeNull();
      for (const name of [
        'content-encoding',
        'content-md5',
        'digest',
        'content-digest',
        'repr-digest',
        'etag',
        'last-modified',
      ]) {
        expect(response.headers.has(name)).toBe(false);
      }
      expect(response.headers.get('content-type')).toBe('application/json');
      expect(response.headers.get('x-response-header')).toBe('preserved');
      expect(await response.json()).toEqual({
        ...body,
        choices: [{ message: { role: 'assistant', content: utf8Sample } }],
      });

      const wire = Buffer.from(` ${JSON.stringify(body)}\r\n`);
      const recordExchange = jest.fn<void, Parameters<RecordExchange>>();
      const captured = await captureCompletion('chat', {
        response: new Response(
          new ReadableStream({
            start(controller) {
              controller.enqueue(wire.subarray(0, 7));
              controller.enqueue(wire.subarray(7));
              controller.close();
            },
          }),
          { headers: { 'content-type': 'application/json' } },
        ),
        signal: prepared.request.signal,
        decryptResponse: prepared.decryptResponse,
        receipt: {
          requestBody: new Uint8Array(),
          signerPolicy: 'gatewayOrModel',
          recordExchange,
        },
      });
      expect((await captured.json()).choices[0].message.content).toBe(
        utf8Sample,
      );
      expect(recordExchange).toHaveBeenCalledTimes(1);
      const [{ id, responseBody: signed }] = recordExchange.mock.calls[0];
      expect(id).toBe(body.id);
      expect(Buffer.from(await signed)).toEqual(wire);

      const tampered =
        ciphertext.slice(0, -1) + (ciphertext.endsWith('0') ? '1' : '0');
      await expect(
        prepared.decryptResponse(
          jsonResponse({
            ...body,
            choices: [{ message: { content: tampered } }],
          }),
        ),
      ).rejects.toMatchObject({ failure: { code: 'e2ee.decryption_failed' } });
    });

    test.each([
      { name: 'LF', lineEnding: '\n', separator: '\n\n', fragmented: false },
      {
        name: 'CRLF',
        lineEnding: '\r\n',
        separator: '\r\n\r\n',
        fragmented: true,
      },
      { name: 'CR', lineEnding: '\r', separator: '\r\r', fragmented: true },
      { name: 'mixed', lineEnding: '\r', separator: '\n\n', fragmented: false },
    ])(
      'decrypts multiline SSE with $name endings and preserves controls and post-DONE bytes',
      async ({ lineEnding, separator, fragmented }) => {
        const { modelKey } = createModelKeys(signingAlgo);
        const prepared = await prepareE2eeChatRequest({
          version: 3,
          request: chatRequest({
            body: JSON.stringify({ ...prompt, stream: true }),
          }),
          modelKey,
        });
        const clientPublicKey =
          prepared.request.headers.get('x-client-pub-key');
        if (clientPublicKey === null) throw new Error('Expected client key');
        const chunk = {
          id: 'chatcmpl-stream',
          choices: [
            {
              delta: {
                content: encryptE2eeText({
                  plaintext: utf8Sample,
                  modelKey: { signingAlgo, publicKey: clientPublicKey },
                }),
              },
            },
          ],
        };
        const prefix = `: keepalive ${utf8Sample}${separator}`;
        const controls = `event: error${lineEnding}event: message${lineEnding}id: part-1${lineEnding}`;
        const suffix =
          'event: error\ndata: {"message":"unchanged"}\n\ndata: [DONE]\n\ndata: ignored after [DONE]\n\n';
        const data = [
          `data: {"id":${JSON.stringify(chunk.id)},`,
          `data: "choices":${JSON.stringify(chunk.choices)}}`,
        ].join(lineEnding);
        const input = Uint8Array.from([
          ...new TextEncoder().encode(
            `\uFEFF${prefix}${controls}${data}${separator}${suffix}`,
          ),
          0xff,
          0xfe,
        ]);
        const source = new ReadableStream<Uint8Array>({
          start(controller) {
            const chunkSize = fragmented ? 1 : input.length;
            for (let offset = 0; offset < input.length; offset += chunkSize) {
              controller.enqueue(input.slice(offset, offset + chunkSize));
            }
            controller.close();
          },
        });
        const response = await prepared.decryptResponse(
          new Response(source, {
            headers: {
              'content-type': 'text/event-stream; charset=utf-8',
              'content-length': '99999',
              'content-encoding': 'br',
              'content-digest': 'sha-256=:encrypted-stream-digest:',
            },
          }),
        );
        expect(response.headers.get('content-length')).toBeNull();
        expect(response.headers.has('content-encoding')).toBe(false);
        expect(response.headers.has('content-digest')).toBe(false);
        expect(response.headers.get('content-type')).toBe(
          'text/event-stream; charset=utf-8',
        );
        const decryptedChunk = {
          ...chunk,
          choices: [{ delta: { content: utf8Sample } }],
        };
        expect(new Uint8Array(await response.arrayBuffer())).toEqual(
          Uint8Array.from([
            ...new TextEncoder().encode(
              `${prefix}${controls}data: ${JSON.stringify(decryptedChunk)}${separator}${suffix}`,
            ),
            0xff,
            0xfe,
          ]),
        );
      },
    );

    test('uses separate response keys for concurrent requests', async () => {
      const { modelKey } = createModelKeys(signingAlgo);
      const prepared = await Promise.all([
        prepareE2eeChatRequest({
          version: 3,
          request: chatRequest(),
          modelKey,
        }),
        prepareE2eeChatRequest({
          version: 3,
          request: chatRequest(),
          modelKey,
        }),
      ]);
      const firstKey = prepared[0].request.headers.get('x-client-pub-key');
      const secondKey = prepared[1].request.headers.get('x-client-pub-key');
      expect(firstKey).not.toBe(secondKey);
      if (firstKey === null) throw new Error('Expected first client key');
      const body = {
        choices: [
          {
            message: {
              content: encryptE2eeText({
                plaintext: 'Only for first request',
                modelKey: { signingAlgo, publicKey: firstKey },
              }),
            },
          },
        ],
      };
      const decrypted = await prepared[0].decryptResponse(jsonResponse(body));
      expect((await decrypted.json()).choices[0].message.content).toBe(
        'Only for first request',
      );
      await expect(
        prepared[1].decryptResponse(jsonResponse(body)),
      ).rejects.toMatchObject({
        failure: { code: 'e2ee.decryption_failed' },
      });
    });
  },
);

test('v3 binds assistant context and tool continuations to their request fields', async () => {
  const { modelKey, keyPair } = createModelKeys();
  const tool = {
    name: 'weather',
    description: 'Check the weather.',
    parameters: { type: 'object', properties: { city: { type: 'string' } } },
  };
  const body = {
    model: prompt.model,
    messages: [
      {
        role: 'assistant',
        content: null,
        reasoning_content: 'private explanation',
        reasoning: 'private summary',
        audio: { format: 'wav', data: 'audio bytes' },
        tool_calls: [
          {
            id: 'call_1',
            type: 'function',
            function: { name: tool.name, arguments: '{"city":"Shanghai"}' },
          },
        ],
      },
      { role: 'tool', tool_call_id: 'call_1', content: '22 C and clear.' },
    ],
    tools: [{ type: 'function', function: tool }],
    tool_choice: { type: 'function', function: { name: tool.name } },
  };
  const { request } = await prepareE2eeChatRequest({
    version: 3,
    request: chatRequest({ body: JSON.stringify(body) }),
    modelKey,
  });
  const aad = buildE2eeRequestAad({
    signingAlgo: modelKey.signingAlgo,
    publicKey: request.headers.get('x-client-pub-key') ?? '',
  });
  function decrypt(ciphertext: string, field: string) {
    return decryptE2eeText({
      ciphertext,
      field,
      clientKeyPair: keyPair,
      associatedData: buildE2eeFieldAad(aad, field),
    });
  }
  const encrypted = await request.json();
  const [assistant, result] = encrypted.messages;
  const call = assistant.tool_calls[0].function;
  const definition = encrypted.tools[0].function;
  expect(assistant.content).toBeNull();
  expect(
    decrypt(assistant.reasoning_content, 'messages[].reasoning_content'),
  ).toBe('private explanation');
  expect(decrypt(assistant.reasoning, 'messages[].reasoning')).toBe(
    'private summary',
  );
  expect(decrypt(assistant.audio.data, 'messages[].audio.data')).toBe(
    'audio bytes',
  );
  expect(decrypt(call.name, 'messages[].tool_calls[].function.name')).toBe(
    tool.name,
  );
  expect(
    decrypt(call.arguments, 'messages[].tool_calls[].function.arguments'),
  ).toBe('{"city":"Shanghai"}');
  expect(decrypt(result.content, 'messages[].content')).toBe('22 C and clear.');
  expect(decrypt(definition.name, 'tools[].function.name')).toBe(tool.name);
  expect(decrypt(definition.description, 'tools[].function.description')).toBe(
    tool.description,
  );
  expect(decrypt(definition.parameters, 'tools[].function.parameters')).toBe(
    JSON.stringify(tool.parameters),
  );
  expect(
    decrypt(encrypted.tool_choice.function.name, 'tool_choice.function.name'),
  ).toBe(tool.name);
});

test('v3 decrypts rich messages and logprobs while preserving unprotected and nullable fields', async () => {
  const { modelKey } = createModelKeys();
  const prepared = await prepareE2eeChatRequest({
    version: 3,
    request: chatRequest(),
    modelKey,
  });
  const publicKey = prepared.request.headers.get('x-client-pub-key') ?? '';
  const encrypt = (plaintext: string) =>
    encryptE2eeText({
      plaintext,
      modelKey: { signingAlgo: modelKey.signingAlgo, publicKey },
    });
  const image = {
    type: 'image_url',
    image_url: { url: 'https://example.test/result.png' },
  };
  const metadata = { cache_hit: true };
  const nullable = [
    {
      message: {
        audio: null,
        function_call: null,
        refusal: null,
        tool_calls: [],
      },
      logprobs: null,
    },
    {
      message: {
        content: null,
        audio: { format: 'mp3', data: null },
        tool_calls: [
          { type: 'function', function: { name: null, arguments: null } },
        ],
        function_call: { name: null, arguments: null },
      },
      logprobs: { content: [] },
    },
  ];
  const response = await prepared.decryptResponse(
    jsonResponse({
      id: 'chat-1',
      choices: [
        {
          message: {
            content: [{ type: 'text', text: encrypt('Hello') }, image],
            audio: { format: 'wav', data: encrypt('audio bytes') },
            provider_metadata: metadata,
          },
          logprobs: {
            content: [
              {
                token: encrypt('Hello'),
                bytes: encrypt('[72,101,108,108,111]'),
                top_logprobs: [
                  { token: encrypt('Hi'), bytes: encrypt('[72,105]') },
                ],
              },
            ],
            refusal: [{ token: encrypt('No'), bytes: encrypt('[78,111]') }],
          },
        },
        {
          message: {
            refusal: encrypt('No'),
            tool_calls: [
              {
                function: {
                  name: encrypt('weather'),
                  arguments: encrypt('{}'),
                },
              },
            ],
          },
        },
        ...nullable,
      ],
    }),
  );
  expect((await response.json()).choices).toEqual([
    {
      message: {
        content: [{ type: 'text', text: 'Hello' }, image],
        audio: { format: 'wav', data: 'audio bytes' },
        provider_metadata: metadata,
      },
      logprobs: {
        content: [
          {
            token: 'Hello',
            bytes: [72, 101, 108, 108, 111],
            top_logprobs: [{ token: 'Hi', bytes: [72, 105] }],
          },
        ],
        refusal: [{ token: 'No', bytes: [78, 111] }],
      },
    },
    {
      message: {
        refusal: 'No',
        tool_calls: [{ function: { name: 'weather', arguments: '{}' } }],
      },
    },
    ...nullable,
  ]);
});

test.each([
  { name: 'caller cancellation', content: '', code: undefined },
  {
    name: 'invalid UTF-8',
    content: Uint8Array.of(0xff),
    code: 'api.invalid_response',
  },
  {
    name: 'invalid UTF-8 before a v4 event is complete',
    content: Uint8Array.of(0xff),
    code: 'api.invalid_response',
    version: 4 as const,
  },
  {
    name: 'invalid JSON',
    content: 'data: {not-json}\n\n',
    code: 'api.invalid_response',
  },
  {
    name: 'invalid ciphertext',
    content: 'data: {"choices":[{"delta":{"content":"00"}}]}\n\n',
    code: 'e2ee.decryption_failed',
  },
])(
  'releases the encrypted SSE source after $name',
  async ({ content, code, version }) => {
    const { modelKey } = createModelKeys();
    const prepared = await prepareE2eeChatRequest({
      version: version ?? 3,
      request: chatRequest({
        body: JSON.stringify({ ...prompt, stream: true }),
      }),
      modelKey,
    });
    let closed!: () => void;
    const sourceClosed = new Promise<void>((resolve) => {
      closed = resolve;
    });
    const cancel = jest.fn(() => {
      closed();
    });
    const source = new ReadableStream<Uint8Array>({
      start(controller) {
        if (content.length > 0)
          controller.enqueue(
            typeof content === 'string'
              ? new TextEncoder().encode(content)
              : content,
          );
        // Stay open: completion must cancel the underlying network body.
      },
      cancel,
    });
    const response = await prepared.decryptResponse(
      new Response(source, {
        headers: { 'content-type': 'text/event-stream' },
      }),
    );
    if (code === undefined) {
      const reason = new Error('caller stopped reading');
      await response.body?.cancel(reason);
      expect(cancel).toHaveBeenCalledWith(reason);
    } else {
      await expect(response.text()).rejects.toMatchObject({
        failure: { code },
      });
    }
    await sourceClosed;
    expect(cancel).toHaveBeenCalledTimes(1);
  },
);

test.each([
  { stream: false, media: 'text/event-stream' },
  { stream: false, media: 'application/json-evil' },
  { stream: true, media: 'application/json' },
  { stream: true, media: 'text/event-stream-evil' },
])(
  'closes a v4 response with media type $media (stream=$stream)',
  async ({ stream, media }) => {
    const { modelKey } = createModelKeys();
    const prepared = await prepareE2eeChatRequest({
      request: chatRequest({ body: JSON.stringify({ ...prompt, stream }) }),
      modelKey,
    });
    const cancel = jest.fn();
    const response = new Response(new ReadableStream({ cancel }), {
      headers: { 'content-type': media },
    });
    await expect(prepared.decryptResponse(response)).rejects.toMatchObject({
      failure: {
        code: 'e2ee.decryption_failed',
        details: { field: 'content_type' },
      },
    });
    expect(cancel).toHaveBeenCalledTimes(1);
  },
);

test.each([false, true])(
  'rejects the wrong v4 media type before buffering JSON (receipts=%s)',
  async (retain) => {
    const { modelKey } = createModelKeys();
    const prepared = await prepareE2eeChatRequest({
      request: chatRequest({
        body: JSON.stringify({ ...prompt, stream: true }),
      }),
      modelKey,
    });
    const cancel = jest.fn();
    const recordExchange = jest.fn();
    const result = captureCompletion('chat', {
      response: new Response(new ReadableStream({ cancel }), {
        headers: { 'content-type': 'application/json' },
      }),
      signal: prepared.request.signal,
      decryptResponse: prepared.decryptResponse,
      receipt: retain
        ? {
            requestBody: new Uint8Array(),
            signerPolicy: 'gatewayOrModel',
            recordExchange,
          }
        : undefined,
    });
    await expect(result).rejects.toMatchObject({
      failure: {
        code: 'e2ee.decryption_failed',
        details: { field: 'content_type' },
      },
    });
    expect(cancel).toHaveBeenCalledTimes(1);
    expect(recordExchange).not.toHaveBeenCalled();
  },
  2000,
);

test.each([
  { name: 'line CR', bytes: new TextEncoder().encode('data: value\r') },
  { name: 'terminal CR', bytes: new TextEncoder().encode('data: [DONE]\r\r') },
  { name: 'partial UTF-8', bytes: Uint8Array.of(0xe2) },
])('preserves upstream SSE failure after $name', async ({ bytes }) => {
  const { modelKey } = createModelKeys();
  const prepared = await prepareE2eeChatRequest({
    version: 4,
    request: chatRequest({
      body: JSON.stringify({ ...prompt, stream: true }),
    }),
    modelKey,
  });
  const failure = new VerificationError({ code: 'ohttp.decryption_failed' });
  const source = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(bytes);
    },
    pull(controller) {
      controller.error(failure);
    },
  });
  const response = await prepared.decryptResponse(
    new Response(source, {
      headers: { 'content-type': 'text/event-stream' },
    }),
  );
  await expect(response.text()).rejects.toMatchObject({
    failure: failure.failure,
  });
});

test.each([3, 4] as const)(
  'preserves OHTTP authentication failures while reading v%i encrypted JSON',
  async (version) => {
    const { modelKey } = createModelKeys();
    const prepared = await prepareE2eeChatRequest({
      version,
      request: chatRequest(),
      modelKey,
    });
    const failure = new VerificationError({ code: 'ohttp.decryption_failed' });
    const response = new Response(
      new ReadableStream({
        start(controller) {
          controller.error(failure);
        },
      }),
      { headers: { 'content-type': 'application/json' } },
    );
    await expect(prepared.decryptResponse(response)).rejects.toMatchObject({
      failure: failure.failure,
    });
  },
);

test.each([3, 4] as const)(
  'passes v%i HTTP errors through without consuming them',
  async (version) => {
    const { modelKey } = createModelKeys();
    const prepared = await prepareE2eeChatRequest({
      version,
      request: chatRequest(),
      modelKey,
    });
    const response = new Response('Gateway unavailable', {
      status: 503,
      headers: { 'content-length': '19', 'content-type': 'text/plain' },
    });
    const result = await prepared.decryptResponse(response);
    expect(result.status).toBe(503);
    expect(result.headers.get('content-length')).toBe('19');
    expect(await result.text()).toBe('Gateway unavailable');
  },
);

test.each(invalidRequests.invalidV3Fields)(
  'rejects a malformed v3 $field before sending',
  async ({ field, body }) => {
    const { modelKey } = createModelKeys();
    const request = chatRequest({
      body: JSON.stringify({ model: 'test-model', ...body }),
    });
    await expect(
      prepareE2eeChatRequest({ request, modelKey, version: 3 }),
    ).rejects.toMatchObject({
      failure: {
        code: 'api.invalid_input',
        details: { field, reason: 'unsupported_value' },
      },
    });
  },
);

describe.each([3, 4] as const)('v%i JSON encoding', (version) => {
  test.each(invalidRequests.invalidJSON)(
    'rejects $name before encryption',
    async ({ body, hex, reason }) => {
      const { modelKey } = createModelKeys();
      const request = chatRequest({
        body: hex ? Buffer.from(hex, 'hex') : body,
      });
      await expect(
        prepareE2eeChatRequest({ request, modelKey, version }),
      ).rejects.toMatchObject({
        failure: { code: 'api.invalid_input', details: { reason } },
      });
    },
  );

  test('rejects malformed UTF-8 in the encrypted response', async () => {
    const { modelKey } = createModelKeys();
    const prepared = await prepareE2eeChatRequest({
      request: chatRequest(),
      modelKey,
      version,
    });
    const response = new Response(
      Buffer.from('{"choices":[],"value":"\xff"}', 'latin1'),
      { headers: { 'content-type': 'application/json' } },
    );
    await expect(prepared.decryptResponse(response)).rejects.toMatchObject({
      failure: { code: 'api.invalid_response' },
    });
  });
});

test('rejects an already aborted request with the original reason', async () => {
  const { modelKey } = createModelKeys();
  const reason = new Error('Cancelled before preparation');
  await expect(
    prepareE2eeChatRequest({
      version: 3,
      request: chatRequest({ signal: AbortSignal.abort(reason) }),
      modelKey,
    }),
  ).rejects.toThrow(reason.message);
});

test.each([3, 4] as const)(
  'stops reading a stalled v%i upload without consuming the original request',
  async (version) => {
    const { modelKey } = createModelKeys();
    const controller = new AbortController();
    const body = new TransformStream<Uint8Array>();
    const writer = body.writable.getWriter();
    const options = {
      method: 'POST',
      body: body.readable,
      duplex: 'half',
      signal: controller.signal,
    };
    const request = new Request(endpoint, options);
    const reason = new Error('Cancelled during upload');
    const preparation = prepareE2eeChatRequest({ version, request, modelKey });
    await writer.write(new TextEncoder().encode('{"model":'));
    controller.abort(reason);
    try {
      await expect(preparation).rejects.toThrow(reason.message);
    } finally {
      await writer.close();
    }
    await expect(request.text()).resolves.toBe('{"model":');
  },
);

test.each([3, 4] as const)(
  'retains v%i wire bytes for receipts when the input has a UTF-8 BOM',
  async (version) => {
    const { modelKey } = createModelKeys();
    const body = new TextEncoder().encode(`\uFEFF${JSON.stringify(prompt)}`);
    const request = chatRequest({ body });
    const options = { request, modelKey, version };
    const wire = await prepareDecodedRequest(
      options,
      await decodeInferenceRequest(request),
      '/v1/chat/completions',
    );
    expect(wire.requestBody).toEqual(
      new Uint8Array(await wire.request.arrayBuffer()),
    );

    const prepared = await prepareE2eeChatRequest(options);
    expect(prepared.request.headers.get('x-encryption-version')).toBe(
      String(version),
    );
    expect(prepared).not.toHaveProperty('requestBody');
    await expect(request.json()).resolves.toEqual(prompt);
  },
);
