import { Buffer } from 'node:buffer';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import streamCases from '../../test-fixtures/stream-receipts.json';
import {
  createResponse,
  createResponseReceipt,
  InferenceClient,
  verifyDeployment,
  verifyResponse,
} from '../src/browser';
import { createEcdsaGateway } from './ecdsa-gateway-fixtures';
import { tlsFingerprint } from './fixtures';
import {
  baseUrl,
  chatRequest,
  chunkedBody,
  createTestGateway,
  inferenceClientOptions,
  jsonResponse,
  keyPair,
  mockNodeGatewayAttestation,
  model,
  signedStreamTail,
  TestNodeInferenceClient,
} from './inference-client-fixtures';
import { createOhttpEndpoint } from './ohttp-fixtures';

describe('Responses API', () => {
  afterEach(() => jest.restoreAllMocks());

  function responsesGateway({
    streaming = false,
    tamper = false,
    providerReceipt = false,
    missingId = false,
    status = 200,
    tee = true,
    rawBody = undefined as Uint8Array | undefined,
  } = {}) {
    const gateway = createTestGateway({
      providerType: tee ? 'vllm' : 'openai',
      attestationSupported: tee,
    });
    const requests: Request[] = [];
    let signatureCalls = 0;
    let receipt: Record<string, string>;
    const raw = Buffer.from(
      rawBody ??
        readFileSync(
          resolve(
            __dirname,
            '../../test-fixtures/responses',
            streaming ? 'response.sse' : 'response.json',
          ),
        ),
    );
    const fetch: typeof globalThis.fetch = async (input, init) => {
      const request = new Request(input, init);
      const url = new URL(request.url);
      if (url.pathname === '/v1/responses') {
        gateway.expectRequestHeader(request);
        expect(gateway.state.gatewayAttestationRequests).toBeGreaterThan(0);
        expect(request.headers.get('x-no-aliasing')).toBe('true');
        expect(request.headers.has('x-client-pub-key')).toBe(false);
        expect(request.headers.has('x-model-pub-key')).toBe(tee);
        requests.push(request.clone());
        const body = new Uint8Array(await request.arrayBuffer());
        receipt = providerReceipt
          ? gateway.createProviderSignature(body, raw)
          : gateway.createGatewaySignature(body, raw);
        const visible = missingId
          ? Buffer.from(
              streaming
                ? 'event: response.output_item.added\ndata: {"id":"item-only","item":{"id":"msg_1"}}\n\n'
                : '{"output":[]}',
            )
          : tamper
            ? Buffer.from(raw.toString().replace('Original', 'Tampered'))
            : raw;
        return new Response(chunkedBody(visible, request.signal), {
          status,
          headers: {
            'content-type': streaming
              ? 'text/event-stream'
              : 'application/json',
          },
        });
      }
      if (url.pathname === '/v1/signature/resp_fixture') {
        signatureCalls++;
        return jsonResponse(receipt);
      }
      return gateway.fetch(request);
    };
    return {
      gateway,
      fetch,
      requests,
      raw,
      signatureCalls: () => signatureCalls,
    };
  }

  test('standalone calls verify a streamed response without a client or ID', async () => {
    const fixture = responsesGateway({ streaming: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const config = inferenceClientOptions(fixture.gateway);
    const { gateway, modelKey } = await verifyDeployment(model, {
      ...config,
      e2ee: false,
    });
    const receipt = createResponseReceipt();
    const stream = await createResponse(
      { ...{ model, input: 'hello', store: false }, stream: true },
      {
        baseUrl,
        headers: config.headers,
        modelKey,
        receipt,
      },
    );
    const events = [];
    for await (const event of stream) events.push(event.type);
    expect(events.length).toBeGreaterThan(0);
    expect(fixture.gateway.state.gatewayAttestationRequests).toBe(1);
    await expect(
      verifyResponse(receipt, { baseUrl, headers: config.headers, gateway }),
    ).resolves.toMatchObject({
      id: 'resp_fixture',
      signatureKind: 'gateway',
    });
    expect(fixture.signatureCalls()).toBe(1);
  });

  test('clears Responses receipts and permits the same ID to be captured again', async () => {
    const fixture = responsesGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const request = { model, input: 'hello', store: false };
    const first = await client.responses.create(request);
    await client.verifyResponse(first.id);
    client.clearResponseCache();
    await expect(client.verifyResponse(first.id)).rejects.toMatchObject({
      failure: { code: 'api.completion_not_found' },
    });
    const next = await client.responses.create(request);
    await client.verifyResponse(next.id);
    client.clearResponseCache();
  });

  test.each([
    { name: 'native JSON', streaming: false, ohttp: false },
    {
      name: 'native stream',
      streaming: true,
      ohttp: false,
    },
    { name: 'OHTTP stream', streaming: true, ohttp: true },
  ])('verifies exact bytes for $name', async (scenario) => {
    const { streaming, ohttp } = scenario;
    const fixture = responsesGateway({ streaming, tee: !ohttp });
    const ecdsa =
      streaming && !ohttp
        ? createEcdsaGateway({ signatureKind: 'gateway' })
        : undefined;
    const requests = ecdsa?.state.requests ?? fixture.requests;
    const endpoint = ohttp
      ? await createOhttpEndpoint({
          fetch: fixture.fetch,
          signingKey: keyPair(1),
        })
      : undefined;
    jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(endpoint?.fetch ?? ecdsa?.fetch ?? fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
      ...(ecdsa
        ? {
            ohttp: false,
            signingAlgo: 'ecdsa',
            gatewayVerification: {
              verifiers: { cpu: { intel: ecdsa.tdxQuoteVerifier } },
            },
            modelVerification: {
              verifiers: { cpu: { intel: ecdsa.tdxQuoteVerifier } },
            },
          }
        : { ohttp, signingAlgo: 'ed25519' }),
    });
    const input = [
      {
        type: 'function_call' as const,
        call_id: 'prior',
        name: 'weather',
        arguments: '{}',
      },
      {
        type: 'function_call_output' as const,
        call_id: 'prior',
        output: '{"temperature":20}',
      },
    ];
    if (streaming) {
      const events = [];
      const stream = await client.responses.create({
        model,
        input,
        store: false,
        stream: true,
      });
      for await (const event of stream) events.push(event);
      expect(events.map((event) => event.type)).toContain(
        'response.function_call_arguments.delta',
      );
      expect(events.at(-1)).toMatchObject({
        type: 'response.completed',
        response: { id: 'resp_fixture' },
      });
    } else {
      const response = await client.responses.create({
        model,
        input,
        store: false,
      });
      expect(response.id).toBe('resp_fixture');
      expect(response.output[2]).toMatchObject({
        type: 'function_call',
        arguments: '{"city":"UTF-8 City é € 🌍"}',
      });
    }
    expect(await requests[0].json()).toMatchObject({
      input,
      store: false,
    });
    await expect(client.verifyResponse('resp_fixture')).resolves.toMatchObject({
      id: 'resp_fixture',
      signatureKind: 'gateway',
      signature: { signer: { signingAlgo: ecdsa ? 'ecdsa' : 'ed25519' } },
    });
    await expect(client.verifyResponse('msg_1')).rejects.toMatchObject({
      failure: { code: 'api.completion_not_found' },
    });
    expect(requests).toHaveLength(1);
    if (endpoint)
      expect(
        endpoint.requests.some(
          (request) => new URL(request.url).pathname === '/ohttp',
        ),
      ).toBe(true);
  });

  test('preserves Node TLS pinning for Responses', async () => {
    const fixture = responsesGateway();
    mockNodeGatewayAttestation({ gateway: fixture.gateway });
    const client = new TestNodeInferenceClient(
      { ...inferenceClientOptions(fixture.gateway), e2ee: false },
      fixture.fetch,
    );
    const response = await client.responses.create({ model, input: 'Hello' });
    await expect(client.verifyResponse(response.id)).resolves.toMatchObject({
      signatureKind: 'gateway',
    });
    expect(client.pinnedSpkiFingerprints).toEqual([tlsFingerprint]);
  });

  test.each([false, true])(
    'rejects tampered bytes (stream: %s)',
    async (streaming) => {
      const fixture = responsesGateway({ streaming, tamper: true });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const response = await client.fetch(
        `${baseUrl}responses`,
        chatRequest({ input: 'Hello', stream: streaming }),
      );
      await response.text();
      await expect(client.verifyResponse('resp_fixture')).rejects.toMatchObject(
        { failure: { code: 'signature.payload_mismatch' } },
      );
    },
  );

  test('requires a Gateway receipt even when model evidence was verified', async () => {
    const fixture = responsesGateway({ providerReceipt: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const request = { model, input: 'Hello' };
    const error = { failure: { code: 'signature.kind_mismatch' } };
    await client.responses.create(request);
    await expect(client.verifyResponse('resp_fixture')).rejects.toMatchObject(
      error,
    );

    const deployment = await client.verifyDeployment(model);
    const { headers } = inferenceClientOptions(fixture.gateway);
    const receipt = createResponseReceipt();
    await createResponse(request, {
      baseUrl,
      headers,
      modelKey: deployment.modelKey,
      receipt,
    });
    await expect(
      verifyResponse(receipt, { baseUrl, headers, ...deployment }),
    ).rejects.toMatchObject(error);
  });

  const responseCreated =
    'event: response.created\ndata: {"type":"response.created","response":{"id":"resp_fixture","status":"in_progress"}}\n\n';
  test.each(streamCases.responses)(
    'Responses stream contract: $name',
    async ({ ending, error }) => {
      const fixture = responsesGateway({
        streaming: true,
        rawBody: Buffer.concat([
          Buffer.from(responseCreated + ending),
          error === null && ending ? signedStreamTail : Buffer.alloc(0),
        ]),
      });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      if (error === null) {
        const stream = await client.responses.create({
          model,
          input: 'Hello',
          stream: true,
        });
        for await (const event of stream) {
          if (event.type !== 'response.created') break;
        }
        await expect(
          client.verifyResponse('resp_fixture'),
        ).resolves.toMatchObject({
          id: 'resp_fixture',
          signatureKind: 'gateway',
        });
      } else {
        const response = await client.fetch(
          `${baseUrl}responses`,
          chatRequest({ input: 'Hello', stream: true }),
        );
        await expect(response.arrayBuffer()).rejects.toMatchObject({
          failure: { code: error },
        });
        await expect(
          client.verifyResponse('resp_fixture'),
        ).rejects.toMatchObject({ failure: { code: error } });
      }
      for (const id of ['msg_1', 'event_only', 'other']) {
        await expect(client.verifyResponse(id)).rejects.toMatchObject({
          failure: { code: 'api.completion_not_found' },
        });
      }
      expect(fixture.signatureCalls()).toBe(error === null ? 1 : 0);
      expect(fixture.requests).toHaveLength(1);
    },
  );

  test('rejects a JSON response without a response ID', async () => {
    const fixture = responsesGateway({ missingId: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const response = await client.fetch(
      `${baseUrl}responses`,
      chatRequest({ input: 'Hello' }),
    );
    await expect(response.text()).rejects.toMatchObject({
      failure: { code: 'api.invalid_response' },
    });
    await expect(client.verifyResponse('resp_fixture')).rejects.toMatchObject({
      failure: { code: 'api.completion_not_found' },
    });
    expect(fixture.signatureCalls()).toBe(0);
  });

  test('passes HTTP errors through without creating a receipt', async () => {
    const fixture = responsesGateway({ status: 400 });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    await expect(
      client.responses.create({ model, input: 'Hello' }),
    ).rejects.toMatchObject({ status: 400 });
    await expect(client.verifyResponse('resp_fixture')).rejects.toMatchObject({
      failure: { code: 'api.completion_not_found' },
    });
  });

  test('rejects E2EE, history and foreign URLs before network I/O', async () => {
    const fixture = responsesGateway();
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(fixture.fetch);
    const options = inferenceClientOptions(fixture.gateway);
    const plain = new InferenceClient({ ...options, e2ee: false });
    const encrypted = new InferenceClient(options);
    for (const [client, url] of [
      [encrypted, `${baseUrl}responses`],
      [plain, `${baseUrl}responses/resp_fixture`],
      [plain, 'https://other.test/v1/responses'],
    ] as const) {
      await expect(
        client.fetch(url, chatRequest({ input: 'Hello' })),
      ).rejects.toMatchObject({ failure: { code: 'api.invalid_input' } });
    }
    expect(fetch).not.toHaveBeenCalled();
  });
});
