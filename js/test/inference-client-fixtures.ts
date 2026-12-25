import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import ed2curve from 'ed2curve';
import nacl from 'tweetnacl';
import type { TdxQuoteVerificationResult } from '../src/browser';
import type { InferenceClientBaseOptions } from '../src/client/inference-client';
import {
  buildE2eeFieldAad,
  buildE2eeRequestAad,
  decryptE2eeBytesWithSharedSecret,
  decryptE2eeText as decryptE2eeValue,
  encryptE2eeText as encryptE2eeValue,
} from '../src/encryption/classical';
import {
  buildE2eeV4RequestAad,
  encryptE2eeV4Blob,
} from '../src/encryption/v4/classical';
import { decodeE2eeV4RequestFrame } from '../src/encryption/v4/frames';
import {
  E2EE_V4_FRAME_KIND_STREAM_END,
  E2EE_V4_FRAME_KIND_STREAM_EVENT,
} from '../src/encryption/v4/protocol';
import {
  InferenceClient as NodeInferenceClient,
  type InferenceClientOptions as NodeInferenceClientOptions,
} from '../src/node';
import * as nodeHttps from '../src/node/https';
import type { JsonObject } from '../src/types/shared';
import {
  appCompose,
  createGatewayTlsQuote,
  createRuntimeEvent,
  sha256,
  tlsFingerprint,
} from './fixtures';

export const signedStreamTail = Buffer.from('data: tail\n\n\xff', 'latin1');

export function chunkedBody(
  bytes: Uint8Array,
  signal: AbortSignal,
): ReadableStream<Uint8Array> {
  let offset = 0;
  return new ReadableStream({
    pull(controller) {
      signal.throwIfAborted();
      if (offset >= bytes.length) return controller.close();
      controller.enqueue(bytes.subarray(offset, offset + 7));
      offset += 7;
    },
  });
}

export const baseUrl = 'https://gateway.test/v1/';

export const model = 'glm-5.3-flash';

export const aggregatorHeader = {
  name: 'x-aggregator-token',
  value: 'aggregator-token',
};

export const eventLog = [createRuntimeEvent('system-ready')];

type CompletionRequest = {
  readonly body: Record<string, unknown>;
  readonly headers: Headers;
};

type TestGatewayState = {
  completionRequests: number;
  gatewayAttestationRequests: number;
  readonly gatewayAttestationIncludeSpkiFingerprints: boolean[];
  readonly metadataModels: string[];
  modelAttestationRequests: number;
  readonly modelAttestationModels: string[];
  readonly completionRequestsSeen: CompletionRequest[];
  readonly decryptedRequestContent: string[];
};

export type TestGateway = {
  readonly fetch: typeof globalThis.fetch;
  readonly expectRequestHeader: (request: Request) => void;
  readonly createProviderSignature: (
    requestBody: Uint8Array,
    responseBody: Uint8Array,
  ) => Record<string, string>;
  readonly createGatewaySignature: (
    requestBody: Uint8Array,
    responseBody: Uint8Array,
  ) => Record<string, string>;
  readonly tdxQuoteVerifier: (quote: string) => TdxQuoteVerificationResult;
  readonly state: TestGatewayState;
};

type CreateTestGatewayParams = {
  readonly expectedRequestHeader?: {
    readonly name: string;
    readonly value: string | null;
  };
  readonly includeModelPublicKey?: boolean;
  readonly includeGpuEvidence?: boolean;
  readonly providerType?: string;
  readonly attestationSupported?: boolean;
  readonly includeSecondModelAttestation?: boolean;
  readonly sharedModelSigner?: boolean;
  readonly streamRecordSeparators?: readonly string[];
};

export function jsonResponse(value: unknown): Response {
  return new Response(JSON.stringify(value), {
    headers: { 'content-type': 'application/json' },
  });
}

export function keyPair(seed: number): nacl.SignKeyPair {
  return nacl.sign.keyPair.fromSeed(Buffer.alloc(32, seed));
}

export function keyHex(key: Uint8Array): string {
  return Buffer.from(key).toString('hex');
}

type EncryptEd25519TextParams = {
  readonly plaintext: string;
  readonly recipientPublicKey: string;
};

export function encryptE2eeText({
  plaintext,
  recipientPublicKey,
}: EncryptEd25519TextParams): string {
  return encryptE2eeValue({
    plaintext,
    modelKey: { signingAlgo: 'ed25519', publicKey: recipientPublicKey },
  });
}

export function v4ChatStream(
  request: Request,
  body: Uint8Array,
  event: JsonObject | null,
): Uint8Array {
  const endpointPath = '/v1/chat/completions';
  const replyKey = {
    signingAlgo: 'ed25519',
    publicKey: request.headers.get('x-client-pub-key') ?? '',
  } as const;
  const modelKey = keyPair(2);
  const { plaintext, sharedSecret } = decryptE2eeBytesWithSharedSecret({
    ciphertext: JSON.parse(new TextDecoder().decode(body)).encrypted_request,
    clientKeyPair: {
      signingAlgo: 'ed25519',
      publicKey: keyHex(modelKey.publicKey),
      x25519SecretKey: ed2curve.convertSecretKey(modelKey.secretKey),
    },
    field: 'encrypted_request',
    associatedData: buildE2eeV4RequestAad({
      replyKey,
      endpointPath,
      outerModel: model,
      outerStream: true,
    }),
  });
  const { requestNonce } = decodeE2eeV4RequestFrame(plaintext);
  const responseSalt = nacl.randomBytes(16);
  function record(payload: JsonObject, chunkSeq: number, isFinal = false) {
    const blob = encryptE2eeV4Blob({
      payload,
      replyKey,
      requestSharedSecret: sharedSecret,
      requestNonce,
      responseSalt,
      endpointPath,
      outerStream: true,
      frameKind: isFinal
        ? E2EE_V4_FRAME_KIND_STREAM_END
        : E2EE_V4_FRAME_KIND_STREAM_EVENT,
      chunkSeq,
      isFinal,
    });
    const field = isFinal ? 'encrypted_end' : 'encrypted_event';
    return `data: ${JSON.stringify({ [field]: blob })}\n\n`;
  }
  const first = record({ id: 'chat-1', choices: [] }, 0);
  if (event === null) return Buffer.from(`${first}data: \xff\n\n`, 'latin1');
  return Buffer.from(
    first +
      record(event, 1) +
      record({ chunk_count: 2 }, 2, true) +
      'data: [DONE]\n\n',
  );
}

function hashBytes(value: Uint8Array): string {
  return createHash('sha256').update(value).digest('hex');
}

export function fixtureId(id: string, requestNumber: number): string {
  return requestNumber === 1 ? id : `${id}-${requestNumber}`;
}

export function streamResponse(events: readonly string[]): Response {
  const encoder = new TextEncoder();
  let index = 0;
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      const event = events[index];
      index += 1;
      if (event === undefined) {
        controller.close();
        return;
      }
      controller.enqueue(encoder.encode(event));
    },
  });
  return new Response(body, {
    headers: {
      'content-type': 'text/event-stream',
      'x-test-completion-id':
        events.join('').match(/"id":"([^"]+)"/)?.[1] ?? '',
    },
  });
}

export function createTestGateway({
  expectedRequestHeader = aggregatorHeader,
  includeModelPublicKey = true,
  includeGpuEvidence = false,
  providerType = 'vllm',
  attestationSupported = true,
  includeSecondModelAttestation = false,
  sharedModelSigner = false,
  streamRecordSeparators,
}: CreateTestGatewayParams = {}): TestGateway {
  const gatewayKeyPair = keyPair(1);
  const modelKeyPair = keyPair(2);
  const secondModelKeyPair = sharedModelSigner ? modelKeyPair : keyPair(3);
  const modelX25519SecretKey = ed2curve.convertSecretKey(
    modelKeyPair.secretKey,
  );
  if (modelX25519SecretKey === null) {
    throw new Error('Failed to create the test model X25519 key');
  }

  const quotes = new Map<string, TdxQuoteVerificationResult>();
  const state: TestGatewayState = {
    completionRequests: 0,
    gatewayAttestationRequests: 0,
    gatewayAttestationIncludeSpkiFingerprints: [],
    metadataModels: [],
    modelAttestationRequests: 0,
    modelAttestationModels: [],
    completionRequestsSeen: [],
    decryptedRequestContent: [],
  };

  function createAttestation(
    nonce: string,
    signingKeyPair: nacl.SignKeyPair,
    includePublicKey: boolean,
    gatewaySpkiFingerprint?: string,
    quoteSuffix = '',
  ) {
    const quoteId = `${keyHex(signingKeyPair.publicKey)}:${nonce}${quoteSuffix}`;
    const quote = createGatewayTlsQuote({
      reportData:
        gatewaySpkiFingerprint === undefined
          ? Buffer.concat([
              Buffer.from(signingKeyPair.publicKey),
              Buffer.from(nonce, 'hex'),
            ])
          : Buffer.concat([
              sha256(
                Buffer.concat([
                  Buffer.from(signingKeyPair.publicKey),
                  Buffer.from(gatewaySpkiFingerprint, 'hex'),
                ]),
              ),
              Buffer.from(nonce, 'hex'),
            ]),
    });
    quotes.set(quoteId, quote);
    return {
      request_nonce: nonce,
      signing_algo: 'ed25519',
      signing_address: keyHex(signingKeyPair.publicKey),
      ...(includePublicKey
        ? { signing_public_key: keyHex(signingKeyPair.publicKey) }
        : {}),
      intel_quote: quoteId,
      event_log: eventLog,
      info: { tcb_info: { app_compose: appCompose } },
      report_data: quote.reportData.toString('hex'),
      ...(gatewaySpkiFingerprint === undefined
        ? {}
        : { tls_cert_fingerprint: gatewaySpkiFingerprint }),
    };
  }

  function expectRequestHeader(request: Request): void {
    const url = new URL(request.url);
    if (
      url.pathname === '/v1/attestation/report' &&
      !url.searchParams.has('model')
    ) {
      for (const name of ['authorization', 'api-key', 'x-api-key']) {
        expect(request.headers.has(name)).toBe(false);
      }
      if (
        ['authorization', 'api-key', 'x-api-key'].includes(
          expectedRequestHeader.name,
        )
      ) {
        return;
      }
    }
    expect(request.headers.get(expectedRequestHeader.name)).toBe(
      expectedRequestHeader.value,
    );
  }

  const fetch: typeof globalThis.fetch = async (input, init) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    expectRequestHeader(request);

    if (url.pathname.startsWith('/v1/model/')) {
      expect(request.method).toBe('GET');
      state.metadataModels.push(
        decodeURIComponent(url.pathname.slice('/v1/model/'.length)),
      );
      return jsonResponse({
        metadata: { providerType, attestationSupported },
      });
    }

    if (url.pathname === '/v1/attestation/report') {
      const nonce = url.searchParams.get('nonce');
      if (nonce === null) {
        throw new Error('Expected an attestation nonce');
      }
      if (url.searchParams.has('model')) {
        expect(url.searchParams.get('provider')).toBe('near');
        state.modelAttestationRequests += 1;
        state.modelAttestationModels.push(url.searchParams.get('model') ?? '');
        return jsonResponse({
          model_attestations: [
            {
              ...createAttestation(nonce, modelKeyPair, includeModelPublicKey),
              ...(includeGpuEvidence && {
                nvidia_payload: JSON.stringify({ nonce }),
              }),
            },
            ...(includeSecondModelAttestation
              ? [
                  createAttestation(
                    nonce,
                    secondModelKeyPair,
                    includeModelPublicKey,
                    undefined,
                    sharedModelSigner ? ':replica-2' : '',
                  ),
                ]
              : []),
          ],
        });
      }
      state.gatewayAttestationRequests += 1;
      const includeSpkiFingerprint =
        url.searchParams.get('include_tls_fingerprint') === 'true';
      state.gatewayAttestationIncludeSpkiFingerprints.push(
        includeSpkiFingerprint,
      );
      return jsonResponse({
        gateway_attestation: createAttestation(
          nonce,
          gatewayKeyPair,
          false,
          includeSpkiFingerprint ? tlsFingerprint : undefined,
        ),
      });
    }

    if (url.pathname !== '/v1/chat/completions') {
      throw new Error(`Unexpected request: ${request.method} ${url.pathname}`);
    }

    state.completionRequests += 1;
    const requestNumber = state.completionRequests;
    const body = JSON.parse(await request.text()) as Record<string, unknown>;
    state.completionRequestsSeen.push({ body, headers: request.headers });

    const clientPublicKey = request.headers.get('x-client-pub-key');
    if (clientPublicKey === null) {
      if (body.stream === true) {
        return streamResponse([
          `data: ${JSON.stringify({
            id: fixtureId('chatcmpl-stream', requestNumber),
            object: 'chat.completion.chunk',
            created: 0,
            model,
            choices: [
              {
                index: 0,
                delta: { content: 'plaintext response' },
                finish_reason: 'stop',
              },
            ],
          })}\n\n`,
          'data: [DONE]\n\n',
          ': response complete\n\n',
        ]);
      }
      return jsonResponse({
        id: fixtureId('chatcmpl-plaintext', requestNumber),
        object: 'chat.completion',
        created: 0,
        model,
        choices: [
          {
            index: 0,
            message: { role: 'assistant', content: 'plaintext response' },
            finish_reason: 'stop',
          },
        ],
      });
    }

    const aad = buildE2eeFieldAad(
      buildE2eeRequestAad({
        signingAlgo: 'ed25519',
        publicKey: clientPublicKey,
      }),
      'messages[].content',
    );
    for (const message of body.messages as { content?: unknown }[]) {
      if (typeof message.content === 'string') {
        state.decryptedRequestContent.push(
          decryptE2eeValue({
            ciphertext: message.content,
            clientKeyPair: {
              signingAlgo: 'ed25519',
              publicKey: keyHex(modelKeyPair.publicKey),
              x25519SecretKey: modelX25519SecretKey,
            },
            associatedData: aad,
            field: 'messages[].content',
          }),
        );
      }
    }

    const encrypt = (plaintext: string) =>
      encryptE2eeText({ plaintext, recipientPublicKey: clientPublicKey });
    if (body.stream === true) {
      const chunk = (content: string, finish_reason: 'stop' | null) => ({
        id: fixtureId('chatcmpl-stream', requestNumber),
        object: 'chat.completion.chunk',
        created: 0,
        model,
        choices: [
          { index: 0, delta: { content: encrypt(content) }, finish_reason },
        ],
      });
      const firstChunk = chunk('hello ', null);
      const secondChunk = chunk('client', 'stop');
      const separator = (index: number): string =>
        streamRecordSeparators?.[index] ?? '\r\r';
      const firstEvent = `data: {\r\ndata: ${JSON.stringify(firstChunk).slice(1)}${separator(0)}`;
      // Split a CRLF inside the JSON event across transport chunks.
      const split = firstEvent.indexOf('\r\n') + 1;
      return streamResponse([
        firstEvent.slice(0, split),
        firstEvent.slice(split),
        `data: ${JSON.stringify(secondChunk)}${separator(1)}`,
        `data: [DONE]${separator(2)}`,
        `: response complete${separator(3)}`,
      ]);
    }

    return jsonResponse({
      id: fixtureId('chatcmpl-test', requestNumber),
      object: 'chat.completion',
      created: 0,
      model,
      choices: [
        {
          index: 0,
          message: { role: 'assistant', content: encrypt('hello client') },
          finish_reason: 'stop',
        },
      ],
    });
  };

  return {
    fetch,
    expectRequestHeader,
    createProviderSignature(
      requestBody: Uint8Array,
      responseBody: Uint8Array,
    ): Record<string, string> {
      const text = `${model}:${hashBytes(requestBody)}:${hashBytes(responseBody)}`;
      return {
        text,
        signature: keyHex(
          nacl.sign.detached(Buffer.from(text), modelKeyPair.secretKey),
        ),
        signing_address: keyHex(modelKeyPair.publicKey),
        signing_algo: 'ed25519',
        signature_kind: 'provider_tee',
      };
    },
    createGatewaySignature(requestBody, responseBody) {
      const text = `${hashBytes(requestBody)}:${hashBytes(responseBody)}`;
      return {
        text,
        signature: keyHex(
          nacl.sign.detached(Buffer.from(text), gatewayKeyPair.secretKey),
        ),
        signing_address: keyHex(gatewayKeyPair.publicKey),
        signing_algo: 'ed25519',
        signature_kind: 'gateway',
      };
    },
    tdxQuoteVerifier(quote: string): TdxQuoteVerificationResult {
      const result = quotes.get(quote);
      if (result === undefined) {
        throw new Error(`Unknown quote: ${quote}`);
      }
      return result;
    },
    state,
  };
}

export function inferenceClientOptions(
  gateway: TestGateway,
): InferenceClientBaseOptions {
  return { ...verifyDeploymentOptions(gateway), e2ee: true, e2eeVersion: 3 };
}

export function verifyDeploymentOptions(gateway: TestGateway) {
  return {
    baseUrl,
    headers: { [aggregatorHeader.name]: aggregatorHeader.value },
    gatewayVerification: {
      verifiers: { cpu: { intel: gateway.tdxQuoteVerifier } },
    },
    modelVerification: {
      verifiers: { cpu: { intel: gateway.tdxQuoteVerifier } },
    },
  };
}

type MockNodeGatewayAttestationParams = {
  readonly gateway: TestGateway;
  readonly peerSpkiFingerprint?: string;
};

export class TestNodeInferenceClient extends NodeInferenceClient {
  readonly pinnedSpkiFingerprints: string[] = [];
  readonly #testPinnedFetch: typeof globalThis.fetch;

  constructor(
    options: NodeInferenceClientOptions,
    testPinnedFetch: typeof globalThis.fetch,
  ) {
    super(options);
    this.#testPinnedFetch = testPinnedFetch;
  }

  protected override createPinnedTlsFetch(
    spkiFingerprint: string,
  ): typeof globalThis.fetch {
    this.pinnedSpkiFingerprints.push(spkiFingerprint);
    return this.#testPinnedFetch;
  }
}

export function mockNodeGatewayAttestation({
  gateway,
  peerSpkiFingerprint = tlsFingerprint,
}: MockNodeGatewayAttestationParams): boolean[] {
  const capturedPeerSpkiFingerprints: boolean[] = [];
  jest
    .spyOn(nodeHttps, 'requestGatewayAttestation')
    .mockImplementation(async (request, capturePeerSpkiFingerprint) => {
      capturedPeerSpkiFingerprints.push(capturePeerSpkiFingerprint);
      const response = await gateway.fetch(request);
      return {
        response,
        ...(capturePeerSpkiFingerprint ? { peerSpkiFingerprint } : {}),
      };
    });
  return capturedPeerSpkiFingerprints;
}

export function chatRequest(body: Record<string, unknown>): RequestInit {
  return {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ model, ...body }),
  };
}

type ChatResponseBuilder = (request: Request, body: Uint8Array) => Uint8Array;

export function signedChatResponse(
  responseBytes: Uint8Array | ChatResponseBuilder,
  contentType = 'text/event-stream',
  stream?: ReadableStream<Uint8Array>,
) {
  const gateway = createTestGateway();
  let signature: Record<string, string>;
  let signatureCalls = 0;
  let sends = 0;
  jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const request = new Request(input, init);
    const path = new URL(request.url).pathname;
    if (path === '/v1/chat/completions') {
      sends++;
      const body = new Uint8Array(await request.arrayBuffer());
      const wire =
        typeof responseBytes === 'function'
          ? responseBytes(request, body)
          : responseBytes;
      signature = gateway.createProviderSignature(body, wire);
      return new Response(stream ?? Buffer.from(wire), {
        headers: { 'content-type': contentType },
      });
    }
    if (path.startsWith('/v1/signature/')) {
      signatureCalls++;
      return jsonResponse(signature);
    }
    return gateway.fetch(request);
  });
  return {
    gateway,
    sends: () => sends,
    signatureCalls: () => signatureCalls,
  };
}

export function mockProviderSignatures(gateway: TestGateway): void {
  jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(createSignatureFetch(gateway));
}

export function isChatCompletionRequest(input: RequestInfo | URL): boolean {
  const url = input instanceof Request ? input.url : input.toString();
  return new URL(url).pathname === '/v1/chat/completions';
}

export function createSignatureFetch(
  gateway: TestGateway,
  kind: 'provider_tee' | 'gateway' = 'provider_tee',
): typeof globalThis.fetch {
  const signatures = new Map<string, Promise<Record<string, string>>>();
  return async (input, init) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    if (url.pathname.startsWith('/v1/signature/')) {
      gateway.expectRequestHeader(request);
      const completionId = url.pathname.slice('/v1/signature/'.length);
      const signature = signatures.get(completionId);
      if (signature === undefined) {
        throw new Error(`No signature for ${completionId}`);
      }
      expect(url.searchParams.get('signing_algo')).toBe('ed25519');
      return jsonResponse(await signature);
    }
    if (url.pathname !== '/v1/chat/completions') {
      return gateway.fetch(request);
    }

    const requestBody = new Uint8Array(await request.clone().arrayBuffer());
    const body = JSON.parse(new TextDecoder().decode(requestBody)) as {
      stream?: boolean;
    };
    const response = await gateway.fetch(request);
    const completionId =
      body.stream === true
        ? (response.headers.get('x-test-completion-id') ?? '')
        : (await response.clone().json()).id;
    signatures.set(
      completionId,
      response
        .clone()
        .arrayBuffer()
        .then((responseBody) =>
          gateway[
            kind === 'gateway'
              ? 'createGatewaySignature'
              : 'createProviderSignature'
          ](requestBody, new Uint8Array(responseBody)),
        ),
    );
    return response;
  };
}
