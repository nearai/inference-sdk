import vectors from '../../test-fixtures/response-signatures.json';
import {
  ApiError,
  type CompletionSignature,
  createChatCompletion,
  InferenceClient,
  verifyDeployment,
  verifyResponse,
} from '../src/browser';
import {
  captureRecord as createResponseRecord,
  verifyRecord,
} from '../src/client/receipts';
import * as node from '../src/node';
import {
  captureCompletion,
  type RecordExchange,
} from '../src/response/capture';
import { claimReceipt } from '../src/response/receipt';
import type { CapturedResponse } from '../src/response/verify';
import { createDeferred, createModelAttestation } from './fixtures';
import {
  baseUrl,
  chatRequest,
  createSignatureFetch,
  createTestGateway,
  inferenceClientOptions,
  model,
  verifyDeploymentOptions,
} from './inference-client-fixtures';

afterEach(() => {
  jest.restoreAllMocks();
});

async function captureChat(contentType: string, chunks: Iterable<Uint8Array>) {
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(chunk);
      controller.close();
    },
  });
  const recordExchange = jest.fn<void, Parameters<RecordExchange>>();
  const response = await captureCompletion('chat', {
    response: new Response(body, { headers: { 'content-type': contentType } }),
    signal: new AbortController().signal,
    receipt: {
      requestBody: new Uint8Array(),
      signerPolicy: 'gatewayOrModel',
      recordExchange,
    },
  });
  return { response, recordExchange };
}

test.each([
  ['application/json', 'Buffer'],
  ['application/json', 'Uint8Array'],
  ['text/event-stream', 'Buffer'],
  ['text/event-stream', 'Uint8Array'],
])(
  'retains original %s bytes when the reader edits a %s chunk',
  async (contentType, kind) => {
    const stream = contentType === 'text/event-stream';
    const json = '{"id":"chat-1","text":"hello"}';
    const first = stream ? `data: ${json}\n\n` : json;
    const last = stream ? 'data: [DONE]\n\n' : '\n';
    const { response, recordExchange } = await captureChat(contentType, [
      kind === 'Buffer' ? Buffer.from(first) : new TextEncoder().encode(first),
      new TextEncoder().encode(last),
    ]);
    if (!response.body) throw new Error('Expected a response body');
    const reader = response.body.getReader();
    const chunk = await reader.read();
    if (chunk.done) throw new Error('Expected a response chunk');
    chunk.value[first.indexOf('hello')] = 'H'.charCodeAt(0);
    await reader.read();
    expect((await reader.read()).done).toBe(true);
    expect(recordExchange).toHaveBeenCalledTimes(1);
    const [{ id, responseBody: signed }] = recordExchange.mock.calls[0];
    expect(id).toBe('chat-1');
    expect(Buffer.from(await signed)).toEqual(Buffer.from(first + last));
  },
);

test.each(['data: [DONE]\r\n\r\n', 'data: [DONE]'])(
  'keeps exact signed bytes across split UTF-8 and CRLF with terminal %j',
  async (terminal) => {
    const visible = `data: {"id":"chat-1","text":"🌍"}\r\n\r\n${terminal}`;
    const wire = Buffer.from(visible + (terminal.endsWith('\n') ? 'tail' : ''));
    const { response, recordExchange } = await captureChat(
      'text/event-stream',
      Array.from(wire, (byte) => Uint8Array.of(byte)),
    );
    await expect(response.text()).resolves.toBe(visible);
    expect(recordExchange).toHaveBeenCalledTimes(1);
    const [{ id, responseBody: signed }] = recordExchange.mock.calls[0];
    expect(id).toBe('chat-1');
    expect(Buffer.from(await signed)).toEqual(wire);
  },
);

test('standalone verification retries the lookup and rechecks supplied signatures offline', async () => {
  const gateway = createTestGateway();
  const fetch = createSignatureFetch(gateway);
  let lookups = 0;
  jest.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
    const request = new Request(input, init);
    if (new URL(request.url).pathname.startsWith('/v1/signature/')) {
      lookups++;
      if (lookups === 1)
        return Promise.resolve(new Response(null, { status: 503 }));
    }
    return fetch(request);
  });
  const config = verifyDeploymentOptions(gateway);
  const deployment = await verifyDeployment(model, config);
  const evidence = {
    baseUrl,
    headers: config.headers,
    gateway: deployment.gateway,
    models: deployment.models,
  };
  const receipt = node.createResponseReceipt();
  await expect(verifyResponse(receipt, evidence)).rejects.toMatchObject({
    failure: { code: 'api.completion_not_found' },
  });
  const completion = await createChatCompletion(
    { model, messages: [{ role: 'user', content: 'hello' }] },
    {
      baseUrl,
      headers: config.headers,
      modelKey: deployment.modelKey,
      receipt,
    },
  );
  expect(lookups).toBe(0);
  await expect(verifyResponse(receipt, evidence)).rejects.toMatchObject({
    failure: { code: 'api.http_status' },
    retryable: true,
  });
  const report = deployment.models[0];
  const otherMode = {
    ...report,
    report: { ...report.report, keyMode: 'ephemeral' },
  };
  const verified = await node.verifyResponse(receipt, {
    ...evidence,
    models: [otherMode, report],
  });
  expect(verified).toMatchObject({ id: completion.id, attestations: [report] });
  const { signature } = verified;
  const offline = { gateway: deployment.gateway, models: [report], signature };
  await expect(verifyResponse(receipt, offline)).resolves.toEqual(verified);
  await expect(
    verifyResponse(receipt, {
      ...evidence,
      signature: { ...signature, signedText: 'another response' },
    }),
  ).rejects.toMatchObject({
    failure: { code: 'signature.payload_mismatch' },
  });
  const different = {
    ...deployment.models[0],
    signingPublicKey: '11'.repeat(32),
  };
  await expect(
    verifyResponse(receipt, { ...offline, models: [different] }),
  ).rejects.toMatchObject({
    failure: { code: 'signature.signer_mismatch' },
  });
  expect(lookups).toBe(2);
  expect(gateway.state.completionRequests).toBe(1);
});

function captureRecord() {
  const signature = (vectors.signatures as CompletionSignature[]).find(
    (s) => s.kind === 'gateway' && s.signer.signingAlgo === 'ed25519',
  );
  if (!signature) throw new Error('Missing Gateway signature fixture');
  const { signer } = signature;
  const response = createDeferred<Uint8Array>();
  const fetchSignature = jest.fn(async () => signature);
  const captured: CapturedResponse = {
    id: 'chat-1',
    requestBody: Buffer.from(vectors.request),
    responseBody: response.promise,
    binding: {
      gateway: {
        signer,
        tcbStatus: 'UpToDate',
        advisoryIds: [],
        report: {
          ...createModelAttestation({ signer }),
          reportedQuoteData: '00'.repeat(64),
        },
        deployment: { appCompose: '{}', runtimeMeasurements: {} },
        tlsBinding: { kind: 'none' },
      },
      signingAlgo: signer.signingAlgo,
      signerPolicy: 'gatewayOnly',
      reports: [],
    },
    fetchSignature,
  };
  const record = createResponseRecord(captured);
  return { record, response, fetchSignature, captured, signature };
}

test('a failed stream keeps its receipt ID but cannot be verified offline', async () => {
  const { captured, response, signature } = captureRecord();
  const receipt = node.createResponseReceipt();
  const recordExchange = claimReceipt(receipt, {});
  recordExchange(captured, 'gatewayOnly');
  const evidence = { gateway: captured.binding.gateway, signature };
  const failure = new Error('stream interrupted');
  const pending = verifyResponse(receipt, evidence);
  response.reject(failure);
  await expect(pending).rejects.toThrow(failure);
  expect(receipt.id).toBe(captured.id);
  await expect(verifyResponse(receipt, evidence)).rejects.toThrow(failure);
});

test.each(['response', 'mismatch'])(
  'retains bytes for a signature retry and releases them on the final result (%s)',
  async (body) => {
    const { record, response, fetchSignature } = captureRecord();
    const unavailable = new ApiError({
      code: 'api.completion_signature_unavailable',
      details: { providerErrorCode: 'pending', providerMessage: 'try again' },
    });
    fetchSignature.mockRejectedValueOnce(unavailable);
    const pending = verifyRecord(record);
    response.resolve(
      Buffer.from(body === 'response' ? vectors.response : body),
    );
    await expect(pending).rejects.toMatchObject({
      failure: unavailable.failure,
    });
    expect(record.captured).toBeDefined();
    for (let i = 0; i < 2; i++) {
      const result = verifyRecord(record);
      if (body === 'response') {
        await expect(result).resolves.toMatchObject({ id: 'chat-1' });
      } else {
        await expect(result).rejects.toMatchObject({
          failure: { code: 'signature.payload_mismatch' },
        });
      }
    }
    expect(record.captured).toBeUndefined();
    expect(fetchSignature).toHaveBeenCalledTimes(2);
  },
);

test.each([false, true])(
  'immediately releases failed response bytes (early verification %s)',
  async (early) => {
    const { record, response, fetchSignature } = captureRecord();
    const pending = early ? verifyRecord(record) : undefined;
    const failure = new ApiError({
      code: 'api.transport_failed',
      details: { resource: 'completion', reason: 'response_body' },
      retryable: true,
    });
    const error = { failure: failure.failure };
    response.reject(failure);
    await expect(response.promise).rejects.toMatchObject(error);
    expect(record.captured).toBeUndefined();
    if (pending) await expect(pending).rejects.toMatchObject(error);
    await expect(verifyRecord(record)).rejects.toMatchObject(error);
    expect(fetchSignature).not.toHaveBeenCalled();
  },
);

test.each([false, true])(
  'preserves the original stream error (early verification %s)',
  async (early) => {
    const gateway = createTestGateway();
    let source!: ReadableStreamDefaultController<Uint8Array>;
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        source = controller;
        source.enqueue(Buffer.from('data: {"id":"chat-1","choices":[]}\n\n'));
      },
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const request = new Request(input, init);
      if (new URL(request.url).pathname === '/v1/chat/completions') {
        return new Response(body, {
          headers: { 'content-type': 'text/event-stream' },
        });
      }
      return gateway.fetch(request);
    });
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      e2ee: false,
    });
    const response = await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [], stream: true }),
    );
    if (!response.body) throw new Error('Expected a Chat stream');
    const reader = response.body.getReader();
    await reader.read();
    const pending = early ? client.verifyResponse('chat-1') : undefined;
    if (early) {
      source.error(
        new ApiError({
          code: 'api.transport_failed',
          details: { resource: 'completion', reason: 'response_body' },
          retryable: true,
        }),
      );
    } else {
      source.enqueue(Buffer.from('data: not-json\n\n'));
    }
    const error = {
      failure: {
        code: early ? 'api.transport_failed' : 'api.invalid_response',
      },
    };
    await expect(reader.read()).rejects.toMatchObject(error);
    if (pending) await expect(pending).rejects.toMatchObject(error);
    await expect(client.verifyResponse('chat-1')).rejects.toMatchObject(error);
    client.clearResponseCache();
  },
);
