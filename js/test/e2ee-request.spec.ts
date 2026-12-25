import { prepareE2eeChatRequest, VerificationError } from '../src';
import { NO_ALIASING_HEADER } from '../src/core/cloud-api';
import {
  buildE2eeFieldAad,
  buildE2eeRequestAad,
  createE2eeClientKeyPair,
  decryptE2eeText,
  encryptE2eeText,
} from '../src/core/e2ee';
import { decodeChatRequest } from '../src/core/e2ee-request';
import type { ClassicalSigningAlgo } from '../src/types/attestation-common';

const endpoint = 'https://gateway.test/v1/chat/completions';
// A, é, €, and 🌍 exercise 1-, 2-, 3-, and 4-byte UTF-8 sequences.
const utf8Sample = 'UTF-8: A é € 🌍';
const prompt = {
  model: 'test-model',
  messages: [{ role: 'user', content: utf8Sample }],
};

function createModelKeys(signingAlgo: ClassicalSigningAlgo = 'ed25519') {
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
      expect(prepared.request.signal.reason).toBe(reason);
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

    test.each(
      [
        { name: 'LF', lineEnding: '\n', separator: '\n\n' },
        { name: 'CRLF', lineEnding: '\r\n', separator: '\r\n\r\n' },
        { name: 'CR', lineEnding: '\r', separator: '\r\r' },
        { name: 'mixed', lineEnding: '\r', separator: '\n\n' },
      ].flatMap((endings) =>
        [false, true].map((fragmented) => ({ ...endings, fragmented })),
      ),
    )(
      'decrypts multiline SSE with $name endings and preserves controls and post-DONE bytes (fragmented=$fragmented)',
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
      await expect(
        prepared[0].decryptResponse(jsonResponse(body)),
      ).resolves.toBeInstanceOf(Response);
      await expect(
        prepared[1].decryptResponse(jsonResponse(body)),
      ).rejects.toMatchObject({
        failure: { code: 'e2ee.decryption_failed' },
      });
    });
  },
);

test.each([
  { name: 'caller cancellation', content: '', code: undefined },
  {
    name: 'invalid UTF-8',
    content: Uint8Array.of(0xff),
    code: 'api.invalid_response',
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
  async ({ content, code }) => {
    const { modelKey } = createModelKeys();
    const prepared = await prepareE2eeChatRequest({
      version: 3,
      request: chatRequest(),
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

test('preserves OHTTP authentication failures while reading encrypted JSON', async () => {
  const { modelKey } = createModelKeys();
  const prepared = await prepareE2eeChatRequest({
    version: 3,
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
  await expect(prepared.decryptResponse(response)).rejects.toBe(failure);
});

test('passes unsuccessful HTTP responses through without consuming them', async () => {
  const { modelKey } = createModelKeys();
  const prepared = await prepareE2eeChatRequest({
    version: 3,
    request: chatRequest(),
    modelKey,
  });
  const response = new Response('Gateway unavailable', {
    status: 503,
    headers: { 'content-length': '19', 'content-type': 'text/plain' },
  });
  expect(await prepared.decryptResponse(response)).toBe(response);
  expect(response.bodyUsed).toBe(false);
  expect(response.headers.get('content-length')).toBe('19');
  expect(await response.text()).toBe('Gateway unavailable');
});

test.each([
  { body: '{invalid', reason: 'invalid_json' },
  { body: '{"messages":[]}', reason: 'unsupported_value' },
])('rejects invalid request body: $reason', async ({ body, reason }) => {
  const { modelKey } = createModelKeys();
  await expect(
    prepareE2eeChatRequest({
      version: 3,
      request: chatRequest({ body }),
      modelKey,
    }),
  ).rejects.toMatchObject({
    failure: { code: 'api.invalid_input', details: { reason } },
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
  ).rejects.toBe(reason);
});

test('does not wait for a stalled request body after cancellation', async () => {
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
  const preparation = prepareE2eeChatRequest({ version: 3, request, modelKey });
  await writer.write(new TextEncoder().encode('{"model":'));
  controller.abort(reason);
  try {
    await expect(preparation).rejects.toBe(reason);
  } finally {
    await writer.close();
  }
});

test('accepts UTF-8 BOM request bodies across shared decoder, v3, and v4', async () => {
  const { modelKey } = createModelKeys('ed25519');
  const bomBody = new TextEncoder().encode(`\uFEFF${JSON.stringify(prompt)}`);

  const decoded = await decodeChatRequest({
    request: chatRequest({ body: bomBody }),
  });
  expect(decoded.body).toEqual(prompt);
  expect(decoded.rawBytes).toEqual(bomBody.subarray(3));

  const preparedV3 = await prepareE2eeChatRequest({
    request: chatRequest({ body: bomBody }),
    modelKey,
    version: 3,
  });
  expect(preparedV3.request.headers.get('x-encryption-version')).toBe('3');

  const preparedV4 = await prepareE2eeChatRequest({
    request: chatRequest({ body: bomBody }),
    modelKey,
  });
  expect(preparedV4.request.headers.get('x-encryption-version')).toBe('4');
});
