import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import Anthropic from '@anthropic-ai/sdk';
import { box, choice, noul, score, TypeSafeClient } from '@typesafe-ai/sdk';
import ed2curve from 'ed2curve';
import OpenAI from 'openai';
import nacl from 'tweetnacl';
import {
  ApiError,
  type AttestationVerificationResult,
  DirectInferenceClient,
  getSdkError,
  InferenceClient,
  type InferenceClientOptions,
  type SystemOneRequest,
  type TdxQuoteVerificationResult,
  VerificationError,
} from '../src';
import type { GatewayAttestationHttpResponse } from '../src/core/cloud-api';
import {
  buildE2eeFieldAad,
  buildE2eeRequestAad,
  decryptE2eeText as decryptE2eeValue,
  encryptE2eeText as encryptE2eeValue,
} from '../src/core/e2ee';
import {
  AttestationClient as NodeAttestationClient,
  InferenceClient as NodeInferenceClient,
} from '../src/node';
import {
  appCompose,
  createGatewayTlsQuote,
  sha256,
  tlsFingerprint,
} from './fixtures';
import { createOhttpEndpoint } from './ohttp-fixtures';

const baseUrl = 'https://gateway.test/v1/';
const model = 'glm-5.3-flash';
const secondModel = 'qwen-3.5';
const aggregatorHeader = {
  name: 'x-aggregator-token',
  value: 'aggregator-token',
};
const directApiKey = 'direct-api-key';
const eventLog = [
  {
    digest: '00'.repeat(48),
    imr: 3,
    event_type: 0,
    event: 'compose-hash',
    event_payload: 'beef',
  },
];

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
  readonly decryptedRequestReasoningContent: string[];
  readonly decryptedRequestReasoning: string[];
  readonly decryptedRequestAudio: string[];
  decryptedTool?: {
    readonly name: string;
    readonly description?: string;
    readonly parameters: string;
  };
  decryptedNamedToolChoice?: string;
  readonly decryptedInputToolCalls: Array<{
    readonly name: string;
    readonly arguments: string;
  }>;
};

type TestGateway = {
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
  readonly providerType?: string;
  readonly attestationSupported?: boolean;
  readonly includeNullableResponseFields?: boolean;
  readonly includeSecondModelAttestation?: boolean;
  readonly sharedModelSigner?: boolean;
  readonly encryptedRefusal?: string;
  readonly streamRecordSeparators?: readonly string[];
};

type RequestedTool = {
  readonly type?: string;
  readonly function?: {
    readonly name: string;
    readonly description?: string;
    readonly parameters: string;
  };
};

type RequestedMessage = {
  readonly content?: unknown;
  readonly reasoning_content?: string;
  readonly reasoning?: string;
  readonly audio?: { readonly data?: string };
  readonly tool_calls?: readonly RequestedFunctionToolCall[];
};

type RequestedFunctionToolCall = {
  readonly function?: {
    readonly name: string;
    readonly arguments: string;
  };
};

type RequestedToolChoice = {
  readonly type?: string;
  readonly function?: { readonly name: string };
};

function jsonResponse(value: unknown): Response {
  return new Response(JSON.stringify(value), {
    headers: { 'content-type': 'application/json' },
  });
}

function keyPair(seed: number): nacl.SignKeyPair {
  return nacl.sign.keyPair.fromSeed(Buffer.alloc(32, seed));
}

function keyHex(key: Uint8Array): string {
  return Buffer.from(key).toString('hex');
}

type EncryptEd25519TextParams = {
  readonly plaintext: string;
  readonly recipientPublicKey: string;
};

function encryptE2eeText({
  plaintext,
  recipientPublicKey,
}: EncryptEd25519TextParams): string {
  return encryptE2eeValue({
    plaintext,
    modelKey: { signingAlgo: 'ed25519', publicKey: recipientPublicKey },
  });
}

type DecryptEd25519TextParams = {
  readonly replyPublicKey: string;
  readonly ciphertext: string;
  readonly recipientSecretKey: Uint8Array;
  readonly field: string;
};

/** The in-memory Gateway fixture implements the Ed25519 v3 model side. */
function decryptE2eeText({
  ciphertext,
  recipientSecretKey,
  replyPublicKey,
  field,
}: DecryptEd25519TextParams): string {
  return decryptE2eeValue({
    ciphertext,
    associatedData: buildE2eeFieldAad(
      buildE2eeRequestAad({
        signingAlgo: 'ed25519',
        publicKey: replyPublicKey,
      }),
      field.replace(/\[\d+\]/g, '[]'),
    ),
    clientKeyPair: {
      signingAlgo: 'ed25519',
      publicKey: '',
      x25519SecretKey: recipientSecretKey,
    },
    field,
  });
}

function hashBytes(value: Uint8Array): string {
  return createHash('sha256').update(value).digest('hex');
}

function fixtureId(id: string, requestNumber: number): string {
  return requestNumber === 1 ? id : `${id}-${requestNumber}`;
}

function streamResponse(events: readonly string[]): Response {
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

function createTestGateway({
  expectedRequestHeader = aggregatorHeader,
  includeModelPublicKey = true,
  providerType = 'vllm',
  attestationSupported = true,
  includeNullableResponseFields = false,
  includeSecondModelAttestation = false,
  sharedModelSigner = false,
  encryptedRefusal,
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
    decryptedRequestReasoningContent: [],
    decryptedRequestReasoning: [],
    decryptedRequestAudio: [],
    decryptedInputToolCalls: [],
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
            createAttestation(nonce, modelKeyPair, includeModelPublicKey),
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

    const messages = body.messages as RequestedMessage[];
    for (const [index, message] of messages.entries()) {
      if (typeof message.content === 'string') {
        state.decryptedRequestContent.push(
          decryptE2eeText({
            ciphertext: message.content,
            recipientSecretKey: modelX25519SecretKey,
            replyPublicKey: clientPublicKey,
            field: `messages[${index}].content`,
          }),
        );
      }
      if (typeof message.reasoning_content === 'string') {
        state.decryptedRequestReasoningContent.push(
          decryptE2eeText({
            ciphertext: message.reasoning_content,
            recipientSecretKey: modelX25519SecretKey,
            replyPublicKey: clientPublicKey,
            field: `messages[${index}].reasoning_content`,
          }),
        );
      }
      if (typeof message.reasoning === 'string') {
        state.decryptedRequestReasoning.push(
          decryptE2eeText({
            ciphertext: message.reasoning,
            recipientSecretKey: modelX25519SecretKey,
            replyPublicKey: clientPublicKey,
            field: `messages[${index}].reasoning`,
          }),
        );
      }
      if (typeof message.audio?.data === 'string') {
        state.decryptedRequestAudio.push(
          decryptE2eeText({
            ciphertext: message.audio.data,
            recipientSecretKey: modelX25519SecretKey,
            replyPublicKey: clientPublicKey,
            field: `messages[${index}].audio.data`,
          }),
        );
      }
      for (const toolCall of message.tool_calls ?? []) {
        if (toolCall.function === undefined) {
          continue;
        }
        state.decryptedInputToolCalls.push({
          name: decryptE2eeText({
            ciphertext: toolCall.function.name,
            recipientSecretKey: modelX25519SecretKey,
            replyPublicKey: clientPublicKey,
            field: `messages[${index}].tool_calls[].function.name`,
          }),
          arguments: decryptE2eeText({
            ciphertext: toolCall.function.arguments,
            recipientSecretKey: modelX25519SecretKey,
            replyPublicKey: clientPublicKey,
            field: `messages[${index}].tool_calls[].function.arguments`,
          }),
        });
      }
    }

    const requestedTools = body.tools as RequestedTool[] | undefined;
    const functionTool = requestedTools?.find(
      (tool) => tool.type === 'function',
    )?.function;
    const usesWebContextSearch =
      requestedTools?.some((tool) => tool.type === 'web_context_search') ??
      false;
    if (functionTool !== undefined) {
      state.decryptedTool = {
        name: decryptE2eeText({
          ciphertext: functionTool.name,
          recipientSecretKey: modelX25519SecretKey,
          replyPublicKey: clientPublicKey,
          field: 'tools[0].function.name',
        }),
        ...(functionTool.description === undefined
          ? {}
          : {
              description: decryptE2eeText({
                ciphertext: functionTool.description,
                recipientSecretKey: modelX25519SecretKey,
                replyPublicKey: clientPublicKey,
                field: 'tools[0].function.description',
              }),
            }),
        parameters: decryptE2eeText({
          ciphertext: functionTool.parameters,
          recipientSecretKey: modelX25519SecretKey,
          replyPublicKey: clientPublicKey,
          field: 'tools[0].function.parameters',
        }),
      };
    }

    const requestedToolChoice = body.tool_choice as
      | RequestedToolChoice
      | undefined;
    if (
      requestedToolChoice?.type === 'function' &&
      requestedToolChoice.function !== undefined
    ) {
      state.decryptedNamedToolChoice = decryptE2eeText({
        ciphertext: requestedToolChoice.function.name,
        recipientSecretKey: modelX25519SecretKey,
        replyPublicKey: clientPublicKey,
        field: 'tool_choice.function.name',
      });
    }

    if (body.stream === true) {
      if (usesWebContextSearch) {
        const toolCallChunk = {
          id: fixtureId('chatcmpl-web-context-search', requestNumber),
          object: 'chat.completion.chunk',
          created: 0,
          model,
          choices: [
            {
              index: 0,
              delta: {
                tool_calls: [
                  {
                    index: 0,
                    id: 'call_search',
                    type: 'function',
                    function: {
                      name: encryptE2eeText({
                        plaintext: 'web_context_search',
                        recipientPublicKey: clientPublicKey,
                      }),
                      arguments: encryptE2eeText({
                        plaintext: '{"query":"NEAR AI"}',
                        recipientPublicKey: clientPublicKey,
                      }),
                    },
                  },
                ],
              },
              finish_reason: null,
            },
          ],
        };
        const toolResultChunk = {
          id: fixtureId('chatcmpl-web-context-search', requestNumber),
          object: 'chat.completion.chunk',
          created: 0,
          model,
          choices: [
            {
              index: 0,
              delta: {
                nearai_tool_result: {
                  tool_call_id: 'call_search',
                  name: 'web_context_search',
                  status: 'completed',
                  output: encryptE2eeText({
                    plaintext: 'NEAR AI search result',
                    recipientPublicKey: clientPublicKey,
                  }),
                },
              },
              finish_reason: null,
            },
          ],
        };
        return streamResponse([
          `data: ${JSON.stringify(toolCallChunk)}\n\n`,
          `data: ${JSON.stringify(toolResultChunk)}\n\n`,
          'data: [DONE]\n\n',
        ]);
      }
      if (functionTool !== undefined) {
        const toolCallChunk = {
          id: fixtureId('chatcmpl-tool-stream', requestNumber),
          object: 'chat.completion.chunk',
          created: 0,
          model,
          choices: [
            {
              index: 0,
              delta: {
                tool_calls: [
                  {
                    index: 0,
                    id: 'call_1',
                    type: 'function',
                    function: {
                      name: encryptE2eeText({
                        plaintext: 'weather',
                        recipientPublicKey: clientPublicKey,
                      }),
                      arguments: encryptE2eeText({
                        plaintext: '{"city":"Shanghai"}',
                        recipientPublicKey: clientPublicKey,
                      }),
                    },
                  },
                ],
              },
              finish_reason: 'tool_calls',
            },
          ],
        };
        return streamResponse([
          `data: ${JSON.stringify(toolCallChunk)}\n\n`,
          'data: [DONE]\n\n',
        ]);
      }
      const firstChunk = {
        id: fixtureId('chatcmpl-stream', requestNumber),
        object: 'chat.completion.chunk',
        created: 0,
        model,
        choices: [
          {
            index: 0,
            delta: {
              content: encryptE2eeText({
                plaintext: 'hello ',
                recipientPublicKey: clientPublicKey,
              }),
            },
            finish_reason: null,
          },
        ],
      };
      const secondChunk = {
        id: fixtureId('chatcmpl-stream', requestNumber),
        object: 'chat.completion.chunk',
        created: 0,
        model,
        choices: [
          {
            index: 0,
            delta: {
              content: encryptE2eeText({
                plaintext: 'client',
                recipientPublicKey: clientPublicKey,
              }),
            },
            finish_reason: 'stop',
          },
        ],
      };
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

    const message =
      functionTool === undefined
        ? {
            role: 'assistant',
            content: encryptE2eeText({
              plaintext: 'hello client',
              recipientPublicKey: clientPublicKey,
            }),
          }
        : {
            role: 'assistant',
            content: null,
            tool_calls: [
              {
                id: 'call_1',
                type: 'function',
                function: {
                  name: encryptE2eeText({
                    plaintext: 'weather',
                    recipientPublicKey: clientPublicKey,
                  }),
                  arguments: encryptE2eeText({
                    plaintext: '{"city":"Shanghai"}',
                    recipientPublicKey: clientPublicKey,
                  }),
                },
              },
            ],
          };
    const responseMessage = {
      ...message,
      ...(includeNullableResponseFields
        ? {
            audio: null,
            function_call: null,
            refusal: null,
            tool_calls: [],
          }
        : {}),
      ...(encryptedRefusal === undefined
        ? {}
        : {
            refusal: encryptE2eeText({
              plaintext: encryptedRefusal,
              recipientPublicKey: clientPublicKey,
            }),
          }),
    };
    return jsonResponse({
      id: fixtureId('chatcmpl-test', requestNumber),
      object: 'chat.completion',
      created: 0,
      model,
      choices: [
        {
          index: 0,
          message: responseMessage,
          finish_reason: 'stop',
          ...(includeNullableResponseFields ? { logprobs: null } : {}),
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

function inferenceClientOptions(gateway: TestGateway): InferenceClientOptions {
  return {
    baseUrl,
    e2ee: true,
    headers: { [aggregatorHeader.name]: aggregatorHeader.value },
    gatewayVerification: { verifiers: { tdxQuote: gateway.tdxQuoteVerifier } },
    modelVerification: { verifiers: { tdxQuote: gateway.tdxQuoteVerifier } },
  };
}

type NodeAttestationClientPrototype = {
  requestGatewayAttestation: (
    request: Request,
    capturePeerSpkiFingerprint: boolean,
  ) => Promise<GatewayAttestationHttpResponse>;
};

type MockNodeGatewayAttestationParams = {
  readonly gateway: TestGateway;
  readonly peerSpkiFingerprint?: string;
};

class TestNodeInferenceClient extends NodeInferenceClient {
  readonly pinnedSpkiFingerprints: string[] = [];
  private readonly testPinnedFetch: typeof globalThis.fetch;

  constructor(
    options: InferenceClientOptions,
    testPinnedFetch: typeof globalThis.fetch,
  ) {
    super(options);
    this.testPinnedFetch = testPinnedFetch;
  }

  protected override createPinnedTlsFetch(
    spkiFingerprint: string,
  ): typeof globalThis.fetch {
    this.pinnedSpkiFingerprints.push(spkiFingerprint);
    return this.testPinnedFetch;
  }
}

function mockNodeGatewayAttestation({
  gateway,
  peerSpkiFingerprint = tlsFingerprint,
}: MockNodeGatewayAttestationParams): boolean[] {
  const capturedPeerSpkiFingerprints: boolean[] = [];
  const prototype =
    NodeAttestationClient.prototype as unknown as NodeAttestationClientPrototype;
  jest
    .spyOn(prototype, 'requestGatewayAttestation')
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

function chatRequest(body: Record<string, unknown>): RequestInit {
  return {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ model, ...body }),
  };
}

function createSignatureFetch(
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

function mockProviderSignatures(gateway: TestGateway): void {
  jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(createSignatureFetch(gateway));
}

function retainedCapture(client: InferenceClient, id: string): unknown {
  const records = Reflect.get(client, 'responseRecords') as Map<
    string,
    { captured?: unknown }
  >;
  return records.get(id)?.captured;
}

function isChatCompletionRequest(input: RequestInfo | URL): boolean {
  const url = input instanceof Request ? input.url : input.toString();
  return new URL(url).pathname === '/v1/chat/completions';
}

describe('inference client', () => {
  afterEach(() => {
    jest.restoreAllMocks();
    jest.useRealTimers();
  });

  test('uses pinned OHTTP for JSON and SSE while retaining evidence, signatures and session reuse', async () => {
    const gateway = createTestGateway();
    const endpoint = await createOhttpEndpoint({
      fetch: createSignatureFetch(gateway),
      signingKey: keyPair(1),
    });
    mockNodeGatewayAttestation({
      gateway: { ...gateway, fetch: endpoint.fetch },
    });
    const pinnedFetch = jest.fn(endpoint.fetch);
    const rawFetch = jest.spyOn(globalThis, 'fetch');
    const client = new TestNodeInferenceClient(
      {
        ...inferenceClientOptions(gateway),
        ohttp: true,
        signingAlgo: 'ed25519',
      },
      pinnedFetch,
    );

    const completion = await client.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'hello JSON' }],
    });
    expect(completion.choices[0].message.content).toBe('hello client');
    await expect(client.verifyResponse(completion.id)).resolves.toMatchObject({
      id: completion.id,
      signatureKind: 'provider_tee',
    });
    const stream = await client.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'hello SSE' }],
      stream: true,
    });
    let id = '';
    let content = '';
    for await (const event of stream) {
      id = event.id;
      content += event.choices[0]?.delta.content ?? '';
    }
    expect(content).toBe('hello client');
    await expect(client.verifyResponse(id)).resolves.toMatchObject({
      id,
      signatureKind: 'provider_tee',
    });
    expect(gateway.state.decryptedRequestContent).toEqual([
      'hello JSON',
      'hello SSE',
    ]);
    expect(gateway.state.gatewayAttestationRequests).toBe(1);
    expect(gateway.state.modelAttestationRequests).toBe(1);
    expect(client.pinnedSpkiFingerprints).toEqual([tlsFingerprint]);
    expect(rawFetch).not.toHaveBeenCalled();
    const pinnedPaths = pinnedFetch.mock.calls.map(
      ([request]) => new URL((request as Request).url).pathname,
    );
    expect(pinnedPaths).toEqual([
      `/v1/model/${model}`,
      '/v1/attestation/report',
      '/ohttp',
      `/v1/signature/${completion.id}`,
      '/ohttp',
      `/v1/signature/${id}`,
    ]);
    for (const request of endpoint.requests) {
      expect(request.headers.get(aggregatorHeader.name)).toBe(
        aggregatorHeader.value,
      );
      if (new URL(request.url).pathname === '/ohttp') {
        expect(request.headers.get('content-type')).toBe(
          'message/ohttp-chunked-req',
        );
        expect(request.headers.has('x-model-pub-key')).toBe(false);
      }
    }
  });

  describe.each(['browser', 'Node'] as const)(
    '%s OHTTP preflight',
    (runtime) => {
      test.each(['missing', 'model-signed', 'malformed-config'] as const)(
        'rejects %s Gateway evidence before authenticated requests',
        async (evidence) => {
          const gateway = createTestGateway();
          const endpoint = await createOhttpEndpoint({
            fetch: gateway.fetch,
            signingKey: keyPair(evidence === 'model-signed' ? 2 : 1),
            attestedKeyConfig:
              evidence === 'malformed-config' ? new Uint8Array([0]) : undefined,
          });
          const fetch = evidence === 'missing' ? gateway.fetch : endpoint.fetch;
          jest.spyOn(globalThis, 'fetch').mockImplementation(fetch);
          if (runtime === 'Node') {
            mockNodeGatewayAttestation({ gateway: { ...gateway, fetch } });
          }
          const options: InferenceClientOptions = {
            ...inferenceClientOptions(gateway),
            ohttp: true,
            signingAlgo: 'ed25519',
          };
          const client =
            runtime === 'Node'
              ? new TestNodeInferenceClient(options, fetch)
              : new InferenceClient(options);
          const verification = client.verify(model);
          const completion = client.fetch(
            `${baseUrl}chat/completions`,
            chatRequest({ messages: [] }),
          );
          const expectedError = {
            failure: {
              code: {
                missing: 'ohttp.attestation_required',
                'model-signed': 'ohttp.signer_mismatch',
                'malformed-config': 'ohttp.key_config_invalid',
              }[evidence],
            },
          };
          await Promise.all([
            expect(verification).rejects.toMatchObject(expectedError),
            expect(completion).rejects.toMatchObject(expectedError),
          ]);
          expect(gateway.state.gatewayAttestationRequests).toBe(1);
          expect(gateway.state.metadataModels).toEqual([]);
          expect(gateway.state.modelAttestationRequests).toBe(0);
          expect(gateway.state.completionRequests).toBe(0);
          expect(
            endpoint.requests.every(
              (request) => new URL(request.url).pathname !== '/ohttp',
            ),
          ).toBe(true);
        },
      );
    },
  );

  test('calls browser Fetch with the global receiver', async () => {
    const gateway = createTestGateway();
    const providerFetch = createSignatureFetch(gateway);
    jest.spyOn(globalThis, 'fetch').mockImplementation(function (
      this: typeof globalThis | undefined,
      input,
      init,
    ) {
      // Browser Fetch accepts a standalone call, but not an arbitrary receiver.
      if (this !== undefined && this !== globalThis) {
        throw new TypeError('Illegal invocation');
      }
      return providerFetch(input, init);
    });
    const client = new InferenceClient(inferenceClientOptions(gateway));
    const completion = await client.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'hello' }],
    });
    await expect(client.verifyResponse(completion.id)).resolves.toMatchObject({
      id: completion.id,
    });
  });

  test('reuses one OpenAI client for concurrent JSON and streaming responses', async () => {
    const gateway = createTestGateway();
    mockProviderSignatures(gateway);
    const inferenceClient = new InferenceClient(
      inferenceClientOptions(gateway),
    );
    const openai = new OpenAI({
      apiKey: directApiKey,
      baseURL: baseUrl,
      fetch: inferenceClient.fetch,
    });
    const [completion, stream] = await Promise.all([
      openai.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'first' }],
      }),
      openai.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'second' }],
        stream: true,
      }),
    ]);
    let streamId = '';
    let streamVerification: Promise<unknown> | undefined;
    for await (const chunk of stream) {
      streamId = chunk.id;
      // The ID is registered before the first chunk reaches the caller.
      streamVerification ??= inferenceClient.verifyResponse(streamId);
    }
    await expect(streamVerification).resolves.toMatchObject({
      id: streamId,
    });
    const verification = inferenceClient.verifyResponse(completion.id);
    expect(inferenceClient.verifyResponse(completion.id)).toBe(verification);
    await expect(verification).resolves.toMatchObject({
      id: completion.id,
    });
    expect(inferenceClient.verifyResponse(completion.id)).toBe(verification);
  });

  function signedChatResponse(
    wire: Uint8Array,
    contentType = 'text/event-stream',
    stream?: ReadableStream<Uint8Array>,
  ) {
    const gateway = createTestGateway();
    let signature: Record<string, string>;
    let signatureCalls = 0;
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const request = new Request(input, init);
      const path = new URL(request.url).pathname;
      if (path === '/v1/chat/completions') {
        signature = gateway.createProviderSignature(
          new Uint8Array(await request.arrayBuffer()),
          wire,
        );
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
    return { gateway, signatureCalls: () => signatureCalls };
  }

  const firstChatChunk = 'data: {"id":"chat-1","choices":[]}\n\n';
  test.each([
    {
      name: 'normal EOF',
      ending: 'data: {"id":"chat-1","choices":[]}\n\n',
      valid: true,
    },
    {
      name: 'DONE with trailing bytes',
      ending: 'data: [DONE]\n\ndata: not-json\n\n',
      valid: true,
    },
    {
      name: 'conflicting response ID',
      ending: 'data: {"id":"other","choices":[]}\n\n',
      valid: false,
    },
    {
      name: 'stream error',
      ending:
        'event: error\ndata: {"type":"error","error":{"message":"failed"}}\n\n',
      valid: false,
    },
  ])('Chat stream receipt: $name', async ({ ending, valid }) => {
    const wire = Buffer.from(firstChatChunk + ending);
    const fixture = signedChatResponse(wire);
    for (const e2ee of [false, true]) {
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee,
      });
      const response = await client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [], stream: true }),
      );
      if (valid) {
        await response.arrayBuffer();
        await expect(client.verifyResponse('chat-1')).resolves.toMatchObject({
          id: 'chat-1',
        });
      } else {
        // E2EE can reject malformed events while the body is being read.
        await response
          .arrayBuffer()
          .catch((error: unknown) => expect(error).toBeInstanceOf(ApiError));
        await expect(client.verifyResponse('chat-1')).rejects.toBeInstanceOf(
          ApiError,
        );
      }
      client.clearResponseCache();
    }
    expect(fixture.signatureCalls()).toBe(valid ? 2 : 0);
  });

  test('rejects the Chat receipt when the signed stream fails decryption', async () => {
    const wire = Buffer.from(
      'data: {"id":"chat-1","choices":[]}\n\ndata: {"id":"chat-1","choices":[{"delta":{"content":"invalid"}}]}\n\ndata: [DONE]\n\n',
    );
    const fixture = signedChatResponse(wire);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: true,
    });
    const response = await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [], stream: true }),
    );
    await expect(response.arrayBuffer()).rejects.toMatchObject({
      failure: { code: 'e2ee.decryption_failed' },
    });
    await expect(client.verifyResponse('chat-1')).rejects.toThrow();
    expect(fixture.signatureCalls()).toBe(0);
  });

  test.each([false, true])(
    'Chat finishes at [DONE] while verification waits for the signed tail (E2EE=%s)',
    async (e2ee) => {
      const prefix = Buffer.from(
        'data: {"id":"chat-1","choices":[]}\n\ndata: [DONE]\n\n',
      );
      const tail = Buffer.from(': signed tail\n\n');
      let source!: ReadableStreamDefaultController<Uint8Array>;
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          source = controller;
          source.enqueue(prefix);
        },
      });
      const fixture = signedChatResponse(
        Buffer.concat([prefix, tail]),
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
      const ids = [];
      for await (const chunk of stream) ids.push(chunk.id);
      expect(ids).toEqual(['chat-1']);
      const receipt = client.verifyResponse('chat-1');
      expect(fixture.signatureCalls()).toBe(0);
      source.enqueue(tail);
      source.close();
      await expect(receipt).resolves.toMatchObject({ id: 'chat-1' });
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

  test.each([
    ['default', undefined, 60 * 60 * 1000],
    ['custom', 1000, 1000],
    ['long', 2 ** 31, 2 ** 31],
  ] as const)(
    'expires response records at the %s TTL independently of the attestation cache',
    async (_label, responseCacheTimeToLiveMs, expectedTtl) => {
      const gateway = createTestGateway();
      mockProviderSignatures(gateway);
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        responseCacheTimeToLiveMs,
      });
      jest.useFakeTimers({
        doNotFake: ['nextTick', 'setImmediate', 'queueMicrotask'],
      });
      const completion = await client.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'hello' }],
      });
      jest.advanceTimersByTime(expectedTtl - 1);
      await client.verifyResponse(completion.id);
      await expect(client.verifyResponse(completion.id)).resolves.toMatchObject(
        {
          id: completion.id,
        },
      );
      jest.advanceTimersByTime(1);
      await expect(client.verifyResponse(completion.id)).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });
    },
  );

  test.each([
    [false, false],
    [false, true],
    [true, false],
    [true, true],
  ])(
    'releases verified bodies while retaining the result (TEE=%s, stream=%s)',
    async (tee, streaming) => {
      const gateway = createTestGateway({
        providerType: tee ? 'vllm' : 'openai',
        attestationSupported: tee,
      });
      const fetch = createSignatureFetch(
        gateway,
        tee ? 'provider_tee' : 'gateway',
      );
      let signatureRequests = 0;
      jest.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
        const request = new Request(input, init);
        if (new URL(request.url).pathname.startsWith('/v1/signature/')) {
          signatureRequests++;
        }
        return fetch(request);
      });
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee: tee,
      });
      const request = {
        model,
        messages: [{ role: 'user' as const, content: 'hello' }],
      };
      let id = '';
      if (streaming) {
        const stream = await client.chat.completions.create({
          ...request,
          stream: true,
        });
        for await (const chunk of stream) id = chunk.id;
      } else {
        id = (await client.chat.completions.create(request)).id;
      }
      expect(retainedCapture(client, id)).toBeDefined();
      const verification = client.verifyResponse(id);
      expect(client.verifyResponse(id)).toBe(verification);
      expect(retainedCapture(client, id)).toBeDefined();
      const result = await verification;
      expect(retainedCapture(client, id)).toBeUndefined();
      expect(client.verifyResponse(id)).toBe(verification);
      expect(await client.verifyResponse(id)).toBe(result);
      expect(signatureRequests).toBe(1);
      client.clearResponseCache();
    },
  );

  test.each([false, true])(
    'clears response bytes and expiry timers while preserving the session (TEE=%s)',
    async (tee) => {
      const gateway = createTestGateway({
        providerType: tee ? 'vllm' : 'openai',
        attestationSupported: tee,
      });
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(
          createSignatureFetch(gateway, tee ? 'provider_tee' : 'gateway'),
        );
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee: tee,
      });
      jest.useFakeTimers({
        doNotFake: ['nextTick', 'setImmediate', 'queueMicrotask'],
      });
      const request = {
        model,
        messages: [{ role: 'user' as const, content: 'hello' }],
      };
      const first = await client.chat.completions.create(request);
      await client.verifyResponse(first.id);
      expect(jest.getTimerCount()).toBe(1);

      client.clearResponseCache();
      client.clearResponseCache();
      expect(jest.getTimerCount()).toBe(0);
      await expect(client.verifyResponse(first.id)).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });

      const next = await client.chat.completions.create(request);
      await expect(client.verifyResponse(next.id)).resolves.toMatchObject({
        id: next.id,
      });
      expect(gateway.state.gatewayAttestationRequests).toBe(1);
      expect(gateway.state.modelAttestationRequests).toBe(tee ? 1 : 0);
      client.clearResponseCache();
      expect(jest.getTimerCount()).toBe(0);
    },
  );

  test('does not retain a response that arrives after the cache was cleared', async () => {
    const gateway = createTestGateway();
    const fetch = createSignatureFetch(gateway);
    let resumeResponse!: () => void;
    let responseReady!: () => void;
    const resume = new Promise<void>((resolve) => {
      resumeResponse = resolve;
    });
    const ready = new Promise<void>((resolve) => {
      responseReady = resolve;
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const response = await fetch(input, init);
      if (isChatCompletionRequest(input)) {
        responseReady();
        await resume;
      }
      return response;
    });
    const client = new InferenceClient(inferenceClientOptions(gateway));
    const completion = client.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'hello' }],
    });
    await ready;
    client.clearResponseCache();
    resumeResponse();
    const result = await completion;
    expect(result.choices[0].message.content).toBe('hello client');
    await expect(client.verifyResponse(result.id)).rejects.toMatchObject({
      failure: { code: 'api.completion_not_found' },
    });
  });

  test.each([
    'attestationCacheTimeToLiveMs',
    'responseCacheTimeToLiveMs',
  ] as const)(
    'rejects invalid durations for %s before network access',
    (field) => {
      const network = jest.spyOn(globalThis, 'fetch');
      for (const value of [
        -1,
        Number.NaN,
        Number.POSITIVE_INFINITY,
        Number.NEGATIVE_INFINITY,
      ]) {
        expect(
          () => new InferenceClient({ apiKey: directApiKey, [field]: value }),
        ).toThrow(
          expect.objectContaining({
            failure: expect.objectContaining({
              code: 'api.invalid_input',
              details: expect.objectContaining({ field }),
            }),
          }),
        );
      }
      expect(network).not.toHaveBeenCalled();
    },
  );

  test.each([404, 503])(
    'retries response verification after HTTP %i',
    async (status) => {
      const gateway = createTestGateway();
      const providerFetch = createSignatureFetch(gateway);
      let signatureRequests = 0;
      jest.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
        const request = new Request(input, init);
        if (new URL(request.url).pathname.startsWith('/v1/signature/')) {
          signatureRequests += 1;
          if (signatureRequests === 1) {
            return Promise.resolve(new Response('try again', { status }));
          }
        }
        return providerFetch(request);
      });
      const client = new InferenceClient(inferenceClientOptions(gateway));
      const completion = await client.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'hello' }],
      });

      const firstAttempt = client.verifyResponse(completion.id);
      expect(client.verifyResponse(completion.id)).toBe(firstAttempt);
      await expect(firstAttempt).rejects.toMatchObject({
        failure: { code: 'api.http_status', details: { status } },
        retryable: true,
      });
      expect(retainedCapture(client, completion.id)).toBeDefined();

      const retry = client.verifyResponse(completion.id);
      expect(client.verifyResponse(completion.id)).toBe(retry);
      await expect(retry).resolves.toMatchObject({
        id: completion.id,
      });
      expect(client.verifyResponse(completion.id)).toBe(retry);
      expect(signatureRequests).toBe(2);
      expect(retainedCapture(client, completion.id)).toBeUndefined();
    },
  );

  test('preserves proxy authorization with an external OpenAI client', async () => {
    const authorization = 'Bearer proxy-token';
    const gateway = createTestGateway({
      expectedRequestHeader: { name: 'authorization', value: authorization },
    });
    mockProviderSignatures(gateway);
    const inferenceClient = new InferenceClient({
      ...inferenceClientOptions(gateway),
      headers: { Authorization: authorization },
    });
    const openai = new OpenAI({
      apiKey: 'unused-placeholder',
      baseURL: baseUrl,
      fetch: inferenceClient.fetch,
      maxRetries: 0,
    });

    const completion = await openai.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'hello' }],
    });
    await expect(
      inferenceClient.verifyResponse(completion.id),
    ).resolves.toMatchObject({
      id: completion.id,
    });
  });

  test.each([true, false])(
    'uses header-only authentication with an external OpenAI client and e2ee=%s',
    async (e2ee) => {
      const gateway = createTestGateway({
        expectedRequestHeader: { name: 'x-api-key', value: 'proxy-key' },
      });
      const providerFetch = createSignatureFetch(gateway);
      const requests: Request[] = [];
      jest.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
        const request = new Request(input, init);
        requests.push(request);
        return providerFetch(request);
      });
      const inferenceClient = new InferenceClient({
        ...inferenceClientOptions(gateway),
        headers: { 'X-API-Key': 'proxy-key' },
        e2ee,
      });
      const openai = new OpenAI({
        apiKey: 'unused-placeholder',
        baseURL: baseUrl,
        fetch: inferenceClient.fetch,
        maxRetries: 0,
      });

      const completion = await openai.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'hello' }],
      });
      const verified = await inferenceClient.verifyResponse(completion.id);

      expect(verified.id).toBe(completion.id);
      expect(verified.completionId).toBe(completion.id);
      for (const request of requests) {
        expect(request.headers.has('authorization')).toBe(false);
      }
    },
  );

  test('verifies the successful response after an OpenAI retry', async () => {
    const gateway = createTestGateway();
    const providerFetch = createSignatureFetch(gateway);
    let attempts = 0;
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      if (isChatCompletionRequest(input) && attempts++ === 0) {
        return new Response('retry', {
          status: 503,
          headers: { 'retry-after-ms': '1' },
        });
      }
      return providerFetch(input, init);
    });
    const inferenceClient = new InferenceClient(
      inferenceClientOptions(gateway),
    );
    const openai = new OpenAI({
      apiKey: directApiKey,
      baseURL: baseUrl,
      fetch: inferenceClient.fetch,
    });
    const completion = await openai.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'hello' }],
    });
    expect(attempts).toBe(2);
    await expect(
      inferenceClient.verifyResponse(completion.id),
    ).resolves.toMatchObject({ id: completion.id });
  });

  test.each([undefined, directApiKey])(
    'supports optional Gateway API key %s',
    async (apiKey) => {
      const gateway = createTestGateway({
        expectedRequestHeader: {
          name: 'authorization',
          value: apiKey === undefined ? null : `Bearer ${apiKey}`,
        },
      });
      jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
      const client = new InferenceClient({
        apiKey,
        baseUrl,
        gatewayVerification: {
          verifiers: { tdxQuote: gateway.tdxQuoteVerifier },
        },
        modelVerification: {
          verifiers: { tdxQuote: gateway.tdxQuoteVerifier },
        },
      });

      await client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
      );

      expect(gateway.state).toMatchObject({
        gatewayAttestationRequests: 1,
        modelAttestationRequests: 1,
        completionRequests: 1,
      });
      expect(gateway.state.gatewayAttestationIncludeSpkiFingerprints).toEqual([
        false,
      ]);
    },
  );

  test.each([true, false])(
    'preverifies without Chat and reuses evidence for 60 minutes (TEE: %s)',
    async (attestationSupported) => {
      const gateway = createTestGateway({ attestationSupported });
      jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
      const now = jest.spyOn(Date, 'now').mockReturnValue(0);
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee: attestationSupported,
      });

      const result: AttestationVerificationResult = await client.verify(model);
      expect(result).toMatchObject({
        verifiedAt: 0,
        gateway: { tcbStatus: 'UpToDate', tlsBinding: { kind: 'none' } },
      });
      expect(result.models).toHaveLength(attestationSupported ? 1 : 0);
      expect(gateway.state).toMatchObject({
        gatewayAttestationRequests: 1,
        modelAttestationRequests: attestationSupported ? 1 : 0,
        completionRequests: 0,
      });
      now.mockReturnValue(42);
      const cached = await client.verify(model);
      expect(cached).toEqual(result);
      now.mockReturnValue(60 * 60 * 1000 - 1);
      await client.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'hello model' }],
      });
      expect(gateway.state).toMatchObject({
        gatewayAttestationRequests: 1,
        metadataModels: [model],
        modelAttestationRequests: attestationSupported ? 1 : 0,
        completionRequests: 1,
      });
      now.mockReturnValue(60 * 60 * 1000);
      await client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({
          messages: [{ role: 'user', content: 'refresh evidence' }],
        }),
      );
      expect(gateway.state).toMatchObject({
        gatewayAttestationRequests: 2,
        metadataModels: [model, model],
        modelAttestationRequests: attestationSupported ? 2 : 0,
        completionRequests: 2,
      });
      const refreshed = await client.verify(model);
      expect(refreshed.verifiedAt).toBe(60 * 60 * 1000);
      expect(refreshed.gateway.report.nonce).not.toBe(
        result.gateway.report.nonce,
      );
      expect(gateway.state.gatewayAttestationRequests).toBe(2);
    },
  );

  test('shares a forced refresh while ordinary callers keep the cached session', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));
    const original = await client.verify(model);
    const other = await client.verify(secondModel);

    const [fresh, cached, joined] = await Promise.all([
      client.verify(model, { forceRefresh: true }),
      client.verify(model),
      client.verify(model, { forceRefresh: true }),
    ]);

    expect(cached).toEqual(original);
    expect(fresh.gateway.report.nonce).not.toBe(original.gateway.report.nonce);
    expect(joined).toEqual(fresh);
    expect(await client.verify(model)).toEqual(fresh);
    expect(await client.verify(secondModel)).toEqual(other);
    expect(gateway.state.modelAttestationModels).toEqual([
      model,
      secondModel,
      model,
    ]);
  });

  test('keeps the cached session after a failed refresh and permits retry', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const tdxQuote = jest.fn(gateway.tdxQuoteVerifier);
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      gatewayVerification: { verifiers: { tdxQuote } },
    });
    const original = await client.verify(model);
    tdxQuote.mockImplementationOnce(() => {
      throw new Error('quote rejected');
    });

    await expect(
      client.verify(model, { forceRefresh: true }),
    ).rejects.toMatchObject({
      failure: { code: 'quote.verification_failed' },
    });
    expect(await client.verify(model)).toEqual(original);
    const fresh = await client.verify(model, { forceRefresh: true });
    expect(fresh.gateway.report.nonce).not.toBe(original.gateway.report.nonce);
    expect(gateway.state.gatewayAttestationRequests).toBe(3);
  });

  test('verifies every request when the attestation cache time-to-live is zero', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      attestationCacheTimeToLiveMs: 0,
    });

    await client.verify(model);
    await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
    );
    await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [{ role: 'user', content: 'hello again' }] }),
    );

    expect(gateway.state).toMatchObject({
      gatewayAttestationRequests: 3,
      modelAttestationRequests: 3,
      completionRequests: 2,
    });
  });

  test('refreshes verified evidence after its cache time-to-live expires', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const now = jest.spyOn(Date, 'now').mockReturnValue(0);
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      attestationCacheTimeToLiveMs: 100,
    });

    await client.verify(model);
    now.mockReturnValue(100);
    await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [{ role: 'user', content: 'hello again' }] }),
    );

    expect(gateway.state).toMatchObject({
      gatewayAttestationRequests: 2,
      modelAttestationRequests: 2,
      completionRequests: 1,
    });
  });

  test('verifies the requested model and passes it to the deployment policy', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const policyModels: string[] = [];
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      deploymentPolicy: ({ model: policyModel }) => {
        policyModels.push(policyModel);
      },
    });

    await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [{ role: 'user', content: 'first model' }] }),
    );
    await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({
        model: secondModel,
        messages: [{ role: 'user', content: 'second model' }],
      }),
    );

    expect(gateway.state.modelAttestationModels).toEqual([model, secondModel]);
    expect(policyModels).toEqual([model, secondModel]);
  });

  test('supports a model deployment verifier without a deployment policy', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const deployment = jest.fn();
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      modelVerification: {
        verifiers: { tdxQuote: gateway.tdxQuoteVerifier, deployment },
      },
    });

    await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
    );

    expect(deployment).toHaveBeenCalledTimes(1);
    expect(deployment).toHaveBeenCalledWith({
      appCompose,
      runtimeMeasurements: expect.any(Object),
    });
    expect(gateway.state.completionRequests).toBe(1);
  });

  test('awaits the model deployment verifier before the policy and Chat', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const calls: string[] = [];
    const deployment = jest.fn(async () => {
      calls.push('verifier started');
      await Promise.resolve();
      calls.push('verifier finished');
    });
    const deploymentPolicy = jest.fn(async () => {
      expect(calls).toEqual(['verifier started', 'verifier finished']);
      calls.push('policy started');
      await Promise.resolve();
      calls.push('policy finished');
      expect(gateway.state.completionRequests).toBe(0);
    });
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      modelVerification: {
        verifiers: { tdxQuote: gateway.tdxQuoteVerifier, deployment },
      },
      deploymentPolicy,
    });

    await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
    );
    expect(deploymentPolicy).toHaveBeenCalledWith({
      model,
      deployment: { appCompose, runtimeMeasurements: expect.any(Object) },
    });
    expect(calls).toEqual([
      'verifier started',
      'verifier finished',
      'policy started',
      'policy finished',
    ]);
    expect(gateway.state.completionRequests).toBe(1);
  });

  test('caches verified sessions by exact model', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));

    await client.verify(model);
    await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({
        model: secondModel,
        messages: [{ role: 'user', content: 'second model' }],
      }),
    );
    await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({
        messages: [{ role: 'user', content: 'first model again' }],
      }),
    );

    expect(gateway.state).toMatchObject({
      gatewayAttestationRequests: 2,
      modelAttestationRequests: 2,
      completionRequests: 2,
    });
    expect(gateway.state.modelAttestationModels).toEqual([model, secondModel]);
  });

  test('keeps concurrent verification separate for different models', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));

    await Promise.all([
      client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [{ role: 'user', content: 'first model' }] }),
      ),
      client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({
          model: secondModel,
          messages: [{ role: 'user', content: 'second model' }],
        }),
      ),
    ]);

    expect(gateway.state.modelAttestationModels).toEqual(
      expect.arrayContaining([model, secondModel]),
    );
    expect(gateway.state.modelAttestationRequests).toBe(2);
  });

  test('shares concurrent verification between verify and Chat for the same model', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));

    const [first, second] = await Promise.all([
      client.verify(model),
      client.verify(model),
      client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [{ role: 'user', content: 'first request' }] }),
      ),
      client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({
          messages: [{ role: 'user', content: 'second request' }],
        }),
      ),
    ]);

    expect(second).toEqual(first);
    expect(first.models).toHaveLength(1);
    expect(gateway.state).toMatchObject({
      gatewayAttestationRequests: 1,
      modelAttestationRequests: 1,
      completionRequests: 2,
    });
  });

  test.each(['gatewayVerification', 'modelVerification'] as const)(
    'does not cache rejected preverification from %s',
    async (verificationOptions) => {
      const gateway = createTestGateway();
      mockProviderSignatures(gateway);
      const tdxQuote = jest
        .fn(gateway.tdxQuoteVerifier)
        .mockImplementationOnce(() => {
          throw new Error('quote rejected');
        });
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        [verificationOptions]: { verifiers: { tdxQuote } },
      });

      await expect(client.verify(model)).rejects.toMatchObject({
        failure: { code: 'quote.verification_failed' },
      });
      expect(gateway.state.completionRequests).toBe(0);

      await client.verify(model);
      const completion = await client.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'hello model' }],
      });
      const verified = await client.verifyResponse(completion.id);
      expect(verified.signatureKind).toBe('provider_tee');
      expect(tdxQuote).toHaveBeenCalledTimes(2);
      expect(gateway.state.gatewayAttestationRequests).toBe(2);
      expect(gateway.state.completionRequests).toBe(1);
    },
  );

  test('aborts one caller without cancelling shared attestation verification', async () => {
    const gateway = createTestGateway();
    let gatewayAttestationRequest: Request | undefined;
    let resolveGatewayAttestation: (response: Response) => void = () => {};
    const gatewayAttestationResponse = new Promise<Response>((resolve) => {
      resolveGatewayAttestation = resolve;
    });
    let notifyGatewayAttestationStarted: () => void = () => {};
    const gatewayAttestationStarted = new Promise<void>((resolve) => {
      notifyGatewayAttestationStarted = resolve;
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const request = new Request(input, init);
      const url = new URL(request.url);
      if (
        url.pathname === '/v1/attestation/report' &&
        !url.searchParams.has('model')
      ) {
        gatewayAttestationRequest = request;
        notifyGatewayAttestationStarted();
        return gatewayAttestationResponse;
      }
      return gateway.fetch(request);
    });
    const client = new InferenceClient(inferenceClientOptions(gateway));
    const controller = new AbortController();

    const aborted = client.fetch(`${baseUrl}chat/completions`, {
      ...chatRequest({ messages: [{ role: 'user', content: 'cancel me' }] }),
      signal: controller.signal,
    });
    await gatewayAttestationStarted;

    const succeeding = client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [{ role: 'user', content: 'still send me' }] }),
    );
    controller.abort();

    await expect(aborted).rejects.toMatchObject({ name: 'AbortError' });
    if (gatewayAttestationRequest === undefined) {
      throw new Error('Expected a Gateway attestation request');
    }
    resolveGatewayAttestation(await gateway.fetch(gatewayAttestationRequest));

    await expect(succeeding).resolves.toBeInstanceOf(Response);
    expect(gateway.state).toMatchObject({
      gatewayAttestationRequests: 1,
      modelAttestationRequests: 1,
      completionRequests: 1,
    });
  });

  test('rejects an empty model before preverification makes any network requests', async () => {
    const gateway = createTestGateway();
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));

    await expect(client.verify('')).rejects.toMatchObject({
      failure: {
        code: 'api.invalid_input',
        details: { field: 'model', reason: 'missing_model' },
      },
    });
    expect(fetch).not.toHaveBeenCalled();
  });

  test('requires a model before it fetches attestation evidence', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));

    await expect(
      client.fetch(`${baseUrl}chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          messages: [{ role: 'user', content: 'hello model' }],
        }),
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'api.invalid_input',
        details: { field: 'request body' },
      },
    });
    expect(gateway.state.gatewayAttestationRequests).toBe(0);
    expect(gateway.state.modelAttestationRequests).toBe(0);
  });

  test('blocks an E2EE request when model evidence has no signing public key', async () => {
    const gateway = createTestGateway({ includeModelPublicKey: false });
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      e2ee: undefined,
    });

    await expect(
      client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
      ),
    ).rejects.toMatchObject({
      failure: { code: 'e2ee.model_public_key_required' },
    });
    expect(gateway.state).toMatchObject({
      gatewayAttestationRequests: 1,
      modelAttestationRequests: 1,
      completionRequests: 0,
    });
  });

  test.each([undefined, true, false])(
    'selects Chat encryption from verified model evidence with e2ee=%s',
    async (e2ee) => {
      for (const tee of [true, false]) {
        const gateway = createTestGateway({
          providerType: tee ? 'vllm' : 'external',
          attestationSupported: tee,
        });
        jest
          .spyOn(globalThis, 'fetch')
          .mockImplementation(
            createSignatureFetch(gateway, tee ? 'provider_tee' : 'gateway'),
          );
        const options = { ...inferenceClientOptions(gateway), e2ee };
        const client = new InferenceClient(options);
        const request = client.fetch(
          `${baseUrl}chat/completions`,
          chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
        );

        if (!tee && e2ee === true) {
          await expect(request).rejects.toMatchObject({
            failure: { code: 'policy.model_attestation_required' },
          });
          expect(gateway.state.completionRequests).toBe(0);
          continue;
        }

        const completion = await (await request).json();
        expect(completion.choices[0].message.content).toBe(
          tee && e2ee !== false ? 'hello client' : 'plaintext response',
        );
        expect(
          gateway.state.completionRequestsSeen[0].headers.has(
            'x-client-pub-key',
          ),
        ).toBe(tee && e2ee !== false);
        await client.verifyResponse(completion.id);
      }
    },
  );

  test('fetch verifies, encrypts, and decrypts a Chat Completions request', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));

    const response = await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
    );

    await expect(response.json()).resolves.toMatchObject({
      choices: [{ message: { content: 'hello client' } }],
    });
    expect(gateway.state.decryptedRequestContent).toEqual(['hello model']);
    expect(
      gateway.state.completionRequestsSeen[0].headers.get('x-model-pub-key'),
    ).toEqual(expect.any(String));
  });

  test('encrypts assistant context fields when present', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));

    await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({
        messages: [
          { role: 'user', content: 'Continue the prior conversation.' },
          {
            role: 'assistant',
            content: null,
            reasoning_content: 'A private intermediate explanation.',
            reasoning: 'A private reasoning summary.',
            audio: { format: 'wav', data: 'private audio bytes' },
          },
        ],
      }),
    );

    expect(gateway.state.decryptedRequestReasoningContent).toEqual([
      'A private intermediate explanation.',
    ]);
    expect(gateway.state.decryptedRequestReasoning).toEqual([
      'A private reasoning summary.',
    ]);
    expect(gateway.state.decryptedRequestAudio).toEqual([
      'private audio bytes',
    ]);
  });

  test('replaces a caller content length after encrypting the request body', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));
    const request = new Request(`${baseUrl}chat/completions`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'content-length': '1',
      },
      body: JSON.stringify({
        model,
        messages: [{ role: 'user', content: 'hello model' }],
      }),
    });

    await client.fetch(request);

    expect(
      gateway.state.completionRequestsSeen[0].headers.get('content-length'),
    ).toBeNull();
  });

  test('returns only the selected signer group from nonadjacent model reports', async () => {
    const gateway = createTestGateway({ includeSecondModelAttestation: true });
    const fetch = createSignatureFetch(gateway);
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const request = new Request(input, init);
      const response = await fetch(request);
      const url = new URL(request.url);
      if (
        url.pathname === '/v1/attestation/report' &&
        url.searchParams.has('model')
      ) {
        const body = await response.json();
        body.model_attestations.push(body.model_attestations[0]);
        return jsonResponse(body);
      }
      return response;
    });
    const client = new InferenceClient(inferenceClientOptions(gateway));

    const result = await client.verify(model);
    expect(result.models.map(({ signer }) => signer.signingAddress)).toEqual([
      keyHex(keyPair(2).publicKey),
      keyHex(keyPair(3).publicKey),
      keyHex(keyPair(2).publicKey),
    ]);
    for (const attestation of [result.gateway, ...result.models]) {
      expect(attestation.report).toMatchObject({
        signer: attestation.signer,
        intelQuote: `${attestation.signer.signingAddress}:${attestation.report.nonce}`,
        eventLog,
        appCompose: attestation.deployment.appCompose,
      });
    }

    const response = await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
    );

    await expect(response.json()).resolves.toMatchObject({
      choices: [{ message: { content: 'hello client' } }],
    });
    expect(gateway.state.decryptedRequestContent).toEqual(['hello model']);
    expect(gateway.state.modelAttestationRequests).toBe(1);
    const receipt = await client.verifyResponse('chatcmpl-test');
    if (receipt.signatureKind !== 'provider_tee')
      throw new Error('Expected model receipt');
    expect(receipt.attestations).toEqual([result.models[0], result.models[2]]);
    expect(receipt.attestation).toBe(result.models[0]);
  });

  test.each(
    [false, true].flatMap((e2ee) =>
      [false, true].map((stream) => ({ e2ee, stream })),
    ),
  )(
    'retains shared-signer reports for Chat (e2ee=$e2ee, stream=$stream)',
    async ({ e2ee, stream }) => {
      const gateway = createTestGateway({
        includeSecondModelAttestation: true,
        sharedModelSigner: true,
      });
      mockProviderSignatures(gateway);
      const deploymentPolicy = jest.fn();
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee,
        deploymentPolicy,
      });
      const preflight = await client.verify(model);
      expect(preflight.models).toHaveLength(2);
      expect(preflight.models[0].report.intelQuote).not.toBe(
        preflight.models[1].report.intelQuote,
      );
      expect(deploymentPolicy).toHaveBeenCalledTimes(2);

      const response = await client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({
          stream,
          messages: [{ role: 'user', content: 'hello model' }],
        }),
      );
      await response.text();
      const verified = await client.verifyResponse(
        stream
          ? 'chatcmpl-stream'
          : e2ee
            ? 'chatcmpl-test'
            : 'chatcmpl-plaintext',
      );
      expect(verified.signatureKind).toBe('provider_tee');
      if (verified.signatureKind !== 'provider_tee')
        throw new Error('Expected model receipt');
      expect(verified.attestations).toEqual(preflight.models);
      expect(verified.attestations[0]).toBe(preflight.models[0]);
      expect(verified.attestations[1]).toBe(preflight.models[1]);
      expect(verified.attestation).toBe(preflight.models[0]);
      expect(gateway.state.modelAttestationRequests).toBe(1);
    },
  );

  test.each([false, true])(
    'keeps Gateway receipts separate from model reports (stream=%s)',
    async (stream) => {
      const gateway = createTestGateway({
        includeSecondModelAttestation: true,
        sharedModelSigner: true,
      });
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(createSignatureFetch(gateway, 'gateway'));
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee: false,
      });
      const preflight = await client.verify(model);
      expect(preflight.models).toHaveLength(2);
      const response = await client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ stream, messages: [{ role: 'user', content: 'hello' }] }),
      );
      await response.text();
      const receipt = await client.verifyResponse(
        stream ? 'chatcmpl-stream' : 'chatcmpl-plaintext',
      );
      expect(receipt.signatureKind).toBe('gateway');
      expect(receipt.attestation).toBe(preflight.gateway);
      expect(receipt).not.toHaveProperty('attestations');
    },
  );

  test.each(['quote', 'policy'] as const)(
    'rejects a %s failure in the second shared-signer report before Chat',
    async (failure) => {
      const gateway = createTestGateway({
        includeSecondModelAttestation: true,
        sharedModelSigner: true,
      });
      mockProviderSignatures(gateway);
      const deploymentPolicy = jest.fn();
      if (failure === 'policy')
        deploymentPolicy
          .mockResolvedValueOnce(undefined)
          .mockRejectedValueOnce(new Error('second deployment rejected'));
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        modelVerification: {
          verifiers: {
            tdxQuote: async (quote) => {
              if (failure === 'quote' && quote.endsWith(':replica-2'))
                throw new Error('second quote rejected');
              return gateway.tdxQuoteVerifier(quote);
            },
          },
        },
        deploymentPolicy,
      });
      await expect(
        client.fetch(
          `${baseUrl}chat/completions`,
          chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
        ),
      ).rejects.toMatchObject({
        failure: {
          code:
            failure === 'quote'
              ? 'quote.verification_failed'
              : 'provenance.verification_failed',
        },
      });
      if (failure === 'policy')
        expect(deploymentPolicy).toHaveBeenCalledTimes(2);
      expect(gateway.state.completionRequests).toBe(0);
    },
  );

  test('keeps the request signer group after a later attestation refresh', async () => {
    const gateway = createTestGateway({
      includeSecondModelAttestation: true,
      sharedModelSigner: true,
    });
    mockProviderSignatures(gateway);
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      attestationCacheTimeToLiveMs: 0,
    });
    const completion = await client.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'hello model' }],
    });
    const refreshed = await client.verify(model);
    const receipt = await client.verifyResponse(completion.id);
    if (receipt.signatureKind !== 'provider_tee')
      throw new Error('Expected model receipt');
    expect(receipt.attestations).toHaveLength(2);
    expect(receipt.attestations[0].report.nonce).not.toBe(
      refreshed.models[0].report.nonce,
    );
    expect(receipt.attestations[0].report.nonce).toBe(
      receipt.attestations[1].report.nonce,
    );
    expect(gateway.state.modelAttestationRequests).toBe(2);
  });

  test.each([false, true])(
    'rejects a provider signature from a different verified model candidate (e2ee=%s)',
    async (e2ee) => {
      const gateway = createTestGateway({
        includeSecondModelAttestation: true,
      });
      const signWithSelectedKey = gateway.createProviderSignature;
      const otherKey = keyPair(3);
      jest
        .spyOn(gateway, 'createProviderSignature')
        .mockImplementation((requestBody, responseBody) => {
          const signature = signWithSelectedKey(requestBody, responseBody);
          return {
            ...signature,
            signing_address: keyHex(otherKey.publicKey),
            signature: keyHex(
              nacl.sign.detached(
                Buffer.from(signature.text),
                otherKey.secretKey,
              ),
            ),
          };
        });
      mockProviderSignatures(gateway);
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee,
      });
      const completion = await client.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'hello' }],
      });

      expect(
        gateway.state.completionRequestsSeen[0].headers.get('x-model-pub-key'),
      ).toBe(keyHex(keyPair(2).publicKey));
      const verification = client.verifyResponse(completion.id);
      await expect(verification).rejects.toMatchObject({
        failure: { code: 'signature.signer_mismatch' },
      });
      expect(retainedCapture(client, completion.id)).toBeUndefined();
      expect(client.verifyResponse(completion.id)).toBe(verification);
    },
  );

  test('decrypts a Chat Completions stream split across transport chunks', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));

    const stream = await client.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'hello model' }],
      stream: true,
    });
    let content = '';
    for await (const chunk of stream) {
      content += chunk.choices[0]?.delta.content ?? '';
    }

    expect(content).toBe('hello client');
  });

  test.each(['\n\n', '\r\n\r\n'])(
    'registers the first SSE event ending in %j before the next event arrives',
    async (separator) => {
      const gateway = createTestGateway({
        streamRecordSeparators: [separator],
      });
      const providerFetch = createSignatureFetch(gateway);
      let resumeStream: () => void = () => {};
      const nextEventReady = new Promise<void>((resolve) => {
        resumeStream = resolve;
      });
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(async (input, init) => {
          const response = await providerFetch(input, init);
          if (!isChatCompletionRequest(input)) return response;
          let chunks = 0;
          return new Response(
            response.body?.pipeThrough(
              new TransformStream<Uint8Array, Uint8Array>({
                async transform(chunk, controller) {
                  // The fixture splits its first event into two transport chunks.
                  if (chunks === 2) await nextEventReady;
                  chunks += 1;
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
        messages: [{ role: 'user', content: 'hello model' }],
        stream: true,
      });
      const iterator = stream[Symbol.asyncIterator]();
      const first = await iterator.next();
      expect(first.value?.choices[0]?.delta.content).toBe('hello ');
      const verification = expect(
        client.verifyResponse('chatcmpl-stream'),
      ).resolves.toMatchObject({
        id: 'chatcmpl-stream',
        signatureKind: 'provider_tee',
      });

      resumeStream();
      expect((await iterator.next()).value?.choices[0]?.delta.content).toBe(
        'client',
      );
      expect((await iterator.next()).done).toBe(true);
      await verification;
    },
  );

  test('finishing a cleared stream does not restore its expiry timer', async () => {
    const gateway = createTestGateway({ streamRecordSeparators: ['\n\n'] });
    let resumeStream!: () => void;
    const resume = new Promise<void>((resolve) => {
      resumeStream = resolve;
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const response = await gateway.fetch(input, init);
      if (!isChatCompletionRequest(input)) return response;
      let chunks = 0;
      return new Response(
        response.body?.pipeThrough(
          new TransformStream<Uint8Array, Uint8Array>({
            async transform(chunk, controller) {
              if (chunks++ === 2) await resume;
              controller.enqueue(chunk);
            },
          }),
        ),
        { headers: response.headers },
      );
    });
    const client = new InferenceClient(inferenceClientOptions(gateway));
    jest.useFakeTimers({
      doNotFake: ['nextTick', 'setImmediate', 'queueMicrotask'],
    });
    const stream = await client.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'hello' }],
      stream: true,
    });
    const iterator = stream[Symbol.asyncIterator]();
    const first = await iterator.next();
    expect(first.value?.choices[0]?.delta.content).toBe('hello ');
    client.clearResponseCache();
    resumeStream();
    expect((await iterator.next()).value?.choices[0]?.delta.content).toBe(
      'client',
    );
    expect((await iterator.next()).done).toBe(true);
    await expect(
      client.verifyResponse('chatcmpl-stream'),
    ).rejects.toMatchObject({
      failure: { code: 'api.completion_not_found' },
    });
    expect(jest.getTimerCount()).toBe(0);
  });

  test('returns a non-streaming completion with verifiable entity bodies', async () => {
    const gateway = createTestGateway();
    mockProviderSignatures(gateway);
    const client = new InferenceClient(inferenceClientOptions(gateway));

    const completion = await client.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'hello model' }],
    });

    expect(completion.choices[0]?.message.content).toBe('hello client');
    await expect(client.verifyResponse(completion.id)).resolves.toMatchObject({
      id: 'chatcmpl-test',
      signatureKind: 'provider_tee',
    });
  });

  test.each([
    {
      name: 'CRLF',
      separators: ['\r\n\r\n', '\r\n\r\n', '\r\n\r\n', '\r\n\r\n'],
    },
    { name: 'mixed', separators: ['\n\r\n', '\r\n\n', '\n\r', '\r\n\r'] },
  ])(
    'verifies multiline SSE with $name record separators after consuming the stream',
    async ({ separators }) => {
      const gateway = createTestGateway({
        streamRecordSeparators: separators,
      });
      mockProviderSignatures(gateway);
      const client = new InferenceClient(inferenceClientOptions(gateway));

      const stream = await client.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'hello model' }],
        stream: true,
      });
      let content = '';
      for await (const chunk of stream) {
        content += chunk.choices[0]?.delta.content ?? '';
      }

      expect(content).toBe('hello client');
      await expect(
        client.verifyResponse('chatcmpl-stream'),
      ).resolves.toMatchObject({
        id: 'chatcmpl-stream',
        signatureKind: 'provider_tee',
      });
    },
  );

  test('supports a non-streaming OpenAI-compatible chat call', async () => {
    const gateway = createTestGateway({
      expectedRequestHeader: {
        name: 'authorization',
        value: 'Bearer browser-token',
      },
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient({
      baseUrl,
      headers: { authorization: 'Bearer browser-token' },
      e2ee: true,
      gatewayVerification: {
        verifiers: { tdxQuote: gateway.tdxQuoteVerifier },
      },
      modelVerification: { verifiers: { tdxQuote: gateway.tdxQuoteVerifier } },
    });

    const completion = await client.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'hello model' }],
    });

    expect(completion.choices[0]?.message.content).toBe('hello client');
    expect(gateway.state.decryptedRequestContent).toEqual(['hello model']);
  });

  test('accepts nullable and empty Chat response fields under E2EE', async () => {
    const gateway = createTestGateway({ includeNullableResponseFields: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));

    const response = await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
    );

    await expect(response.json()).resolves.toMatchObject({
      choices: [
        {
          message: {
            content: 'hello client',
            audio: null,
            function_call: null,
            refusal: null,
            tool_calls: [],
          },
          logprobs: null,
        },
      ],
    });
  });

  test('decrypts rich response text and audio without rewriting other parts', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      if (!isChatCompletionRequest(input)) {
        return gateway.fetch(input, init);
      }
      const request = new Request(input, init);
      const clientPublicKey = request.headers.get('x-client-pub-key');
      if (clientPublicKey === null) {
        throw new Error('Expected an E2EE client key');
      }
      return jsonResponse({
        id: 'chatcmpl-rich-response',
        choices: [
          {
            message: {
              role: 'assistant',
              content: [
                {
                  type: 'text',
                  text: encryptE2eeText({
                    plaintext: 'The image shows a lighthouse.',
                    recipientPublicKey: clientPublicKey,
                  }),
                },
                {
                  type: 'image_url',
                  image_url: { url: 'https://example.test/result.png' },
                },
              ],
              audio: {
                format: 'wav',
                data: encryptE2eeText({
                  plaintext: 'audio bytes',
                  recipientPublicKey: clientPublicKey,
                }),
              },
              provider_metadata: { cache_hit: true },
            },
          },
        ],
      });
    });
    const client = new InferenceClient(inferenceClientOptions(gateway));

    const response = await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [{ role: 'user', content: 'describe this' }] }),
    );

    await expect(response.json()).resolves.toMatchObject({
      choices: [
        {
          message: {
            content: [
              { type: 'text', text: 'The image shows a lighthouse.' },
              {
                type: 'image_url',
                image_url: { url: 'https://example.test/result.png' },
              },
            ],
            audio: { format: 'wav', data: 'audio bytes' },
            provider_metadata: { cache_hit: true },
          },
        },
      ],
    });
  });

  test('decrypts all-fields logprobs', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      if (!isChatCompletionRequest(input)) {
        return gateway.fetch(input, init);
      }
      const request = new Request(input, init);
      const clientPublicKey = request.headers.get('x-client-pub-key');
      if (clientPublicKey === null) {
        throw new Error('Expected an E2EE client key');
      }
      return jsonResponse({
        id: 'chatcmpl-logprobs',
        choices: [
          {
            message: {
              role: 'assistant',
              content: encryptE2eeText({
                plaintext: 'Hello',
                recipientPublicKey: clientPublicKey,
              }),
            },
            logprobs: {
              content: [
                {
                  token: encryptE2eeText({
                    plaintext: 'Hello',
                    recipientPublicKey: clientPublicKey,
                  }),
                  bytes: encryptE2eeText({
                    plaintext: JSON.stringify([72, 101, 108, 108, 111]),
                    recipientPublicKey: clientPublicKey,
                  }),
                  top_logprobs: [
                    {
                      token: encryptE2eeText({
                        plaintext: 'Hi',
                        recipientPublicKey: clientPublicKey,
                      }),
                      bytes: encryptE2eeText({
                        plaintext: JSON.stringify([72, 105]),
                        recipientPublicKey: clientPublicKey,
                      }),
                    },
                  ],
                },
              ],
              refusal: [
                {
                  token: encryptE2eeText({
                    plaintext: 'No',
                    recipientPublicKey: clientPublicKey,
                  }),
                  bytes: encryptE2eeText({
                    plaintext: JSON.stringify([78, 111]),
                    recipientPublicKey: clientPublicKey,
                  }),
                },
              ],
            },
          },
        ],
      });
    });
    const client = new InferenceClient(inferenceClientOptions(gateway));

    const response = await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [{ role: 'user', content: 'Say hello.' }] }),
    );

    await expect(response.json()).resolves.toMatchObject({
      choices: [
        {
          message: { content: 'Hello' },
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
      ],
    });
  });

  test('uses all-fields E2EE for standard function tools', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));

    const response = await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({
        messages: [{ role: 'user', content: 'check the weather' }],
        tools: [
          {
            type: 'function',
            function: {
              name: 'weather',
              description: 'Look up the current weather.',
              parameters: {
                type: 'object',
                properties: { city: { type: 'string' } },
              },
            },
          },
        ],
      }),
    );

    await expect(response.json()).resolves.toMatchObject({
      choices: [
        {
          message: {
            tool_calls: [
              {
                function: { name: 'weather', arguments: '{"city":"Shanghai"}' },
              },
            ],
          },
        },
      ],
    });
    expect(gateway.state.decryptedTool).toEqual({
      name: 'weather',
      description: 'Look up the current weather.',
      parameters: JSON.stringify({
        type: 'object',
        properties: { city: { type: 'string' } },
      }),
    });
    expect(
      gateway.state.completionRequestsSeen[0].headers.get(
        'x-encrypt-all-fields',
      ),
    ).toBe('true');
  });

  test('preserves response fields the SDK does not transform', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      if (!isChatCompletionRequest(input)) {
        return gateway.fetch(input, init);
      }
      return jsonResponse({
        id: 'chatcmpl-tool-result',
        choices: [
          {
            message: {
              role: 'assistant',
              content: null,
              audio: { format: 'mp3', data: null },
              tool_calls: [
                {
                  type: 'function',
                  function: { name: null, arguments: null },
                },
              ],
              function_call: { name: null, arguments: null },
            },
            logprobs: { content: [] },
          },
        ],
      });
    });
    const client = new InferenceClient(inferenceClientOptions(gateway));

    const response = await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({
        messages: [{ role: 'user', content: 'check the weather' }],
        tools: [
          {
            type: 'function',
            function: { name: 'weather', parameters: { type: 'object' } },
          },
        ],
      }),
    );

    await expect(response.json()).resolves.toMatchObject({
      choices: [
        {
          message: {
            audio: { format: 'mp3', data: null },
            tool_calls: [{ function: { name: null, arguments: null } }],
            function_call: { name: null, arguments: null },
          },
          logprobs: { content: [] },
        },
      ],
    });
  });

  test('encrypts a tool continuation and decrypts all-fields response values', async () => {
    const gateway = createTestGateway({
      encryptedRefusal: 'I cannot provide that information.',
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));

    const response = await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({
        messages: [
          { role: 'user', content: 'What is the weather in Shanghai?' },
          {
            role: 'assistant',
            content: null,
            tool_calls: [
              {
                id: 'call_1',
                type: 'function',
                function: {
                  name: 'weather',
                  arguments: '{"city":"Shanghai"}',
                },
              },
            ],
          },
          {
            role: 'tool',
            tool_call_id: 'call_1',
            content: '22 C and clear.',
          },
        ],
        tools: [
          {
            type: 'function',
            function: {
              name: 'weather',
              parameters: { type: 'object' },
            },
          },
        ],
        tool_choice: { type: 'function', function: { name: 'weather' } },
      }),
    );

    await expect(response.json()).resolves.toMatchObject({
      choices: [
        {
          message: {
            refusal: 'I cannot provide that information.',
            tool_calls: [
              {
                function: { name: 'weather', arguments: '{"city":"Shanghai"}' },
              },
            ],
          },
        },
      ],
    });
    expect(gateway.state.decryptedRequestContent).toEqual([
      'What is the weather in Shanghai?',
      '22 C and clear.',
    ]);
    expect(gateway.state.decryptedInputToolCalls).toEqual([
      { name: 'weather', arguments: '{"city":"Shanghai"}' },
    ]);
    expect(gateway.state.decryptedNamedToolChoice).toBe('weather');
  });

  test('decrypts standard function tool calls in a Chat Completions stream', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));

    const stream = await client.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'check the weather' }],
      stream: true,
      tools: [
        {
          type: 'function',
          function: {
            name: 'weather',
            description: 'Look up the current weather.',
            parameters: { type: 'object' },
          },
        },
      ],
    });
    const toolCalls: Array<{ name?: string; arguments?: string }> = [];
    for await (const chunk of stream) {
      for (const toolCall of chunk.choices[0]?.delta.tool_calls ?? []) {
        toolCalls.push({
          name: toolCall.function?.name,
          arguments: toolCall.function?.arguments,
        });
      }
    }

    expect(toolCalls).toEqual([
      { name: 'weather', arguments: '{"city":"Shanghai"}' },
    ]);
    expect(
      gateway.state.completionRequestsSeen[0].headers.get(
        'x-encrypt-all-fields',
      ),
    ).toBe('true');
  });

  test('supports an encrypted web_context_search stream', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));

    const response = await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({
        messages: [{ role: 'user', content: 'Search for NEAR AI.' }],
        stream: true,
        tools: [{ type: 'web_context_search' }],
      }),
    );
    const stream = await response.text();

    expect(stream).toContain('"name":"web_context_search"');
    expect(stream).toContain('"arguments":"{\\"query\\":\\"NEAR AI\\"}"');
    expect(stream).toContain('"output":"NEAR AI search result"');
    expect(
      gateway.state.completionRequestsSeen[0].headers.get(
        'x-encrypt-all-fields',
      ),
    ).toBe('true');
    expect(gateway.state.completionRequestsSeen[0].body.tools).toEqual([
      { type: 'web_context_search' },
    ]);
  });

  test('leaves web_context_search request acceptance to the Gateway', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));

    const response = await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({
        messages: [{ role: 'user', content: 'Search for NEAR AI.' }],
        tools: [{ type: 'web_context_search' }],
      }),
    );

    await expect(response.json()).resolves.toMatchObject({
      choices: [{ message: { content: 'hello client' } }],
    });
    expect(gateway.state.completionRequests).toBe(1);
  });

  test('rejects the receipt when an encrypted Chat JSON response fails decryption', async () => {
    const fixture = signedChatResponse(
      Buffer.from(
        JSON.stringify({
          id: 'chatcmpl-tampered',
          choices: [
            {
              message: { role: 'assistant', content: 'not-a-valid-ciphertext' },
            },
          ],
        }),
      ),
      'application/json',
    );
    const client = new InferenceClient(inferenceClientOptions(fixture.gateway));

    await expect(
      client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
      ),
    ).rejects.toMatchObject({
      failure: {
        code: 'e2ee.decryption_failed',
        details: { field: 'choices[0].message.content' },
      },
    });
    await expect(
      client.verifyResponse('chatcmpl-tampered'),
    ).rejects.toMatchObject({
      failure: { code: 'api.completion_not_found' },
    });
    expect(fixture.signatureCalls()).toBe(0);
  });

  test('returns non-success Chat responses without decrypting them', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      if (!isChatCompletionRequest(input)) {
        return gateway.fetch(input, init);
      }
      return new Response(JSON.stringify({ error: { message: 'try later' } }), {
        status: 503,
        headers: { 'content-type': 'application/json' },
      });
    });
    const client = new InferenceClient(inferenceClientOptions(gateway));

    const response = await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
    );

    expect(response.status).toBe(503);
    await expect(response.json()).resolves.toEqual({
      error: { message: 'try later' },
    });
  });

  test.each([false])(
    'keeps verification and model routing with e2ee=%s',
    async (e2ee) => {
      const gateway = createTestGateway();
      mockProviderSignatures(gateway);
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee,
      });
      const richContent = [{ type: 'text', text: 'plain Chat payload' }];

      const response = await client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [{ role: 'user', content: richContent }] }),
      );

      const completion = await response.json();
      expect(completion).toMatchObject({
        choices: [{ message: { content: 'plaintext response' } }],
      });
      await expect(client.verifyResponse(completion.id)).resolves.toMatchObject(
        {
          signatureKind: 'provider_tee',
          signature: { signer: { signingAlgo: 'ed25519' } },
        },
      );
      expect(gateway.state).toMatchObject({
        gatewayAttestationRequests: 1,
        modelAttestationRequests: 1,
        completionRequests: 1,
      });
      const request = gateway.state.completionRequestsSeen[0];
      expect(request.body.messages).toEqual([
        { role: 'user', content: richContent },
      ]);
      expect(request.headers.get('x-signing-algo')).toBeNull();
      expect(request.headers.get('x-client-pub-key')).toBeNull();
      expect(request.headers.get('x-model-pub-key')).toBe(
        keyHex(keyPair(2).publicKey),
      );
    },
  );

  test.each(['verifier', 'policy'])(
    'does not send a completion when the model deployment %s rejects it',
    async (rejectedHook) => {
      const gateway = createTestGateway();
      jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
      const deployment = jest.fn(async () => {
        if (rejectedHook === 'verifier')
          throw new Error('deployment is not approved');
      });
      const deploymentPolicy = jest.fn(async () => {
        if (rejectedHook === 'policy')
          throw new Error('deployment is not approved');
      });
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        modelVerification: {
          verifiers: { tdxQuote: gateway.tdxQuoteVerifier, deployment },
        },
        deploymentPolicy,
      });

      await expect(client.verify(model)).rejects.toMatchObject({
        failure: { code: 'provenance.verification_failed' },
      });
      await expect(
        client.fetch(
          `${baseUrl}chat/completions`,
          chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
        ),
      ).rejects.toMatchObject({
        failure: { code: 'provenance.verification_failed' },
      });
      expect(deployment).toHaveBeenCalledTimes(2);
      expect(deploymentPolicy).toHaveBeenCalledTimes(
        rejectedHook === 'verifier' ? 0 : 2,
      );
      expect(gateway.state.completionRequests).toBe(0);
    },
  );

  test('does not send a completion when model verification fails', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      modelVerification: {
        verifiers: {
          tdxQuote: () => {
            throw new Error('model quote rejected');
          },
        },
      },
    });

    await expect(
      client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
      ),
    ).rejects.toMatchObject({
      failure: { code: 'quote.verification_failed' },
    });
    expect(gateway.state.completionRequests).toBe(0);
  });

  test.each(['http', 'empty'] as const)(
    'does not fall back to Gateway-only when NEAR evidence is %s',
    async (failure) => {
      const gateway = createTestGateway();
      jest.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
        const request = new Request(input, init);
        const url = new URL(request.url);
        if (
          url.pathname === '/v1/attestation/report' &&
          url.searchParams.has('model')
        ) {
          expect(url.searchParams.get('provider')).toBe('near');
          return Promise.resolve(
            failure === 'http'
              ? new Response('', { status: 503 })
              : jsonResponse({ model_attestations: [] }),
          );
        }
        return gateway.fetch(request);
      });
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee: false,
      });

      await expect(
        client.fetch(
          `${baseUrl}chat/completions`,
          chatRequest({ messages: [] }),
        ),
      ).rejects.toMatchObject({
        failure: {
          code:
            failure === 'http'
              ? 'api.http_status'
              : 'policy.model_attestation_required',
        },
      });
      expect(gateway.state.completionRequests).toBe(0);
    },
  );

  test('encrypts rich content and forwards other Chat fields to the Gateway', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));
    const richContent = [
      { type: 'text', text: 'describe this image' },
      {
        type: 'image_url',
        image_url: { url: 'https://example.test/image.png' },
      },
    ];

    await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({
        messages: [
          {
            role: 'user',
            content: richContent,
            provider_message_option: { detail: 'high' },
          },
        ],
        response_format: { type: 'json_object' },
        provider_request_option: { priority: 'normal' },
        tools: [{ type: 'provider_extension', setting: 'enabled' }],
      }),
    );

    expect(JSON.parse(gateway.state.decryptedRequestContent[0] ?? '')).toEqual(
      richContent,
    );
    expect(gateway.state.completionRequestsSeen[0]?.body).toMatchObject({
      response_format: { type: 'json_object' },
      provider_request_option: { priority: 'normal' },
      tools: [{ type: 'provider_extension', setting: 'enabled' }],
      messages: [
        {
          provider_message_option: { detail: 'high' },
        },
      ],
    });
    expect(
      gateway.state.completionRequestsSeen[0]?.headers.get(
        'x-encrypt-all-fields',
      ),
    ).toBe('true');
    expect(gateway.state).toMatchObject({
      gatewayAttestationRequests: 1,
      modelAttestationRequests: 1,
      completionRequests: 1,
    });
  });

  test('rejects unsupported paths before it fetches attestation evidence', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const client = new InferenceClient(inferenceClientOptions(gateway));

    await expect(
      client.fetch(
        `${baseUrl}responses/resp_fixture`,
        chatRequest({ input: 'hello model' }),
      ),
    ).rejects.toMatchObject({
      failure: { code: 'api.invalid_input', details: { field: 'request' } },
    });
    expect(gateway.state.gatewayAttestationRequests).toBe(0);
    expect(gateway.state.modelAttestationRequests).toBe(0);
  });

  describe.each([
    { providerType: 'external', attestationSupported: false },
    { providerType: 'chutes', attestationSupported: true },
    { providerType: 'vllm', attestationSupported: false },
  ])('Gateway-only $providerType models', (metadata) => {
    test.each([
      { entrypoint: 'fetch', stream: false, configuration: 'empty' },
      { entrypoint: 'fetch', stream: true, configuration: 'backends' },
      { entrypoint: 'chat', stream: false, configuration: 'backends' },
      { entrypoint: 'chat', stream: true, configuration: 'empty' },
    ])(
      'verifies plaintext with $entrypoint (stream=$stream, model verification=$configuration)',
      async ({ entrypoint, stream, configuration }) => {
        const gateway = createTestGateway(metadata);
        const tdxQuote = jest.fn(gateway.tdxQuoteVerifier);
        const gpuEvidence = jest.fn();
        jest
          .spyOn(globalThis, 'fetch')
          .mockImplementation(createSignatureFetch(gateway, 'gateway'));
        const client = new InferenceClient({
          ...inferenceClientOptions(gateway),
          e2ee: false,
          modelVerification:
            configuration === 'empty'
              ? {}
              : { verifiers: { tdxQuote, gpuEvidence } },
          headers: {
            [aggregatorHeader.name]: aggregatorHeader.value,
            'x-model-pub-key': 'stale-default-key',
          },
        });
        const headers = {
          'content-type': 'application/json',
          'x-model-pub-key': 'stale-request-key',
          'x-signing-algo': 'ed25519',
          'x-client-pub-key': 'stale-client-key',
          'x-encryption-version': '2',
          'x-encrypt-all-fields': 'true',
        };
        const body = {
          model,
          messages: [{ role: 'user' as const, content: 'UTF-8: A é € 🌍' }],
        };
        let completionId: string;
        if (entrypoint === 'fetch') {
          const response = await client.fetch(`${baseUrl}chat/completions`, {
            method: 'POST',
            headers,
            body: JSON.stringify({ ...body, stream }, null, 2),
          });
          if (stream) {
            expect(await response.text()).toContain('plaintext response');
            completionId = 'chatcmpl-stream';
          } else {
            const completion = await response.json();
            expect(completion.choices[0].message.content).toBe(
              'plaintext response',
            );
            completionId = completion.id;
          }
        } else if (stream) {
          const completion = await client.chat.completions.create(
            { ...body, stream: true },
            { headers },
          );
          completionId = '';
          let content = '';
          for await (const event of completion) {
            completionId = event.id;
            content += event.choices[0]?.delta.content ?? '';
          }
          expect(content).toBe('plaintext response');
        } else {
          const completion = await client.chat.completions.create(body, {
            headers,
          });
          expect(completion.choices[0].message.content).toBe(
            'plaintext response',
          );
          completionId = completion.id;
        }
        await expect(
          client.verifyResponse(completionId),
        ).resolves.toMatchObject({
          id: completionId,
          signatureKind: 'gateway',
          attestation: {
            signer: { signingAddress: keyHex(keyPair(1).publicKey) },
          },
        });
        expect(gateway.state).toMatchObject({
          gatewayAttestationRequests: 1,
          metadataModels: [model],
          modelAttestationRequests: 0,
          completionRequests: 1,
        });
        const sent = gateway.state.completionRequestsSeen[0];
        expect(sent.body.messages).toEqual([
          { role: 'user', content: 'UTF-8: A é € 🌍' },
        ]);
        for (const name of [
          'x-model-pub-key',
          'x-signing-algo',
          'x-client-pub-key',
          'x-encryption-version',
          'x-encrypt-all-fields',
        ])
          expect(sent.headers.has(name)).toBe(false);
        expect(sent.headers.get('x-no-aliasing')).toBe('true');
        expect(tdxQuote).not.toHaveBeenCalled();
        expect(gpuEvidence).not.toHaveBeenCalled();
      },
    );

    test('uses pinned metadata and Gateway OHTTP for JSON and SSE without model evidence', async () => {
      const gateway = createTestGateway(metadata);
      const endpoint = await createOhttpEndpoint({
        fetch: createSignatureFetch(gateway, 'gateway'),
        signingKey: keyPair(1),
      });
      mockNodeGatewayAttestation({
        gateway: { ...gateway, fetch: endpoint.fetch },
      });
      const pinnedFetch = jest.fn(endpoint.fetch);
      const rawFetch = jest.spyOn(globalThis, 'fetch');
      const client = new TestNodeInferenceClient(
        {
          ...inferenceClientOptions(gateway),
          e2ee: false,
          ohttp: true,
          signingAlgo: 'ed25519',
        },
        pinnedFetch,
      );

      const completion = await client.chat.completions.create({
        model,
        messages: [],
      });
      await expect(client.verifyResponse(completion.id)).resolves.toMatchObject(
        {
          signatureKind: 'gateway',
        },
      );
      const stream = await client.chat.completions.create({
        model,
        messages: [],
        stream: true,
      });
      let id = '';
      let content = '';
      for await (const event of stream) {
        id = event.id;
        content += event.choices[0]?.delta.content ?? '';
      }
      expect(content).toBe('plaintext response');
      await expect(client.verifyResponse(id)).resolves.toMatchObject({
        signatureKind: 'gateway',
      });
      expect(gateway.state).toMatchObject({
        gatewayAttestationRequests: 1,
        metadataModels: [model],
        modelAttestationRequests: 0,
      });
      expect(client.pinnedSpkiFingerprints).toEqual([tlsFingerprint]);
      expect(rawFetch).not.toHaveBeenCalled();
      expect(
        pinnedFetch.mock.calls.map(
          ([request]) => new URL((request as Request).url).pathname,
        ),
      ).toEqual([
        `/v1/model/${model}`,
        '/ohttp',
        `/v1/signature/${completion.id}`,
        '/ohttp',
        `/v1/signature/${id}`,
      ]);
    });

    test.each(['tampered', 'provider_tee'] as const)(
      'rejects a %s receipt',
      async (receipt) => {
        const gateway = createTestGateway(metadata);
        const signatureFetch = createSignatureFetch(
          gateway,
          receipt === 'provider_tee' ? 'provider_tee' : 'gateway',
        );
        jest
          .spyOn(globalThis, 'fetch')
          .mockImplementation(async (input, init) => {
            const request = new Request(input, init);
            const response = await signatureFetch(request);
            if (
              receipt === 'tampered' &&
              new URL(request.url).pathname.startsWith('/v1/signature/')
            ) {
              return jsonResponse({
                ...(await response.json()),
                signature: '00'.repeat(64),
              });
            }
            return response;
          });
        const client = new InferenceClient({
          ...inferenceClientOptions(gateway),
          e2ee: false,
        });
        const completion = await client.chat.completions.create({
          model,
          messages: [],
        });

        await expect(
          client.verifyResponse(completion.id),
        ).rejects.toMatchObject({
          failure: {
            code:
              receipt === 'tampered'
                ? 'signature.invalid'
                : 'signature.kind_mismatch',
          },
        });
      },
    );

    test.each([
      { name: 'field encryption', options: { e2ee: true } },
      {
        name: 'deployment policy',
        options: { deploymentPolicy: () => undefined },
      },
      {
        name: 'model evidence policy',
        options: { modelVerification: { policy: {} } },
      },
      {
        name: 'deployment verifier',
        options: {
          modelVerification: { verifiers: { deployment: () => undefined } },
        },
      },
    ])('rejects explicit $name requirements', async ({ options }) => {
      const gateway = createTestGateway(metadata);
      jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee: false,
        ...options,
      });

      await expect(
        client.fetch(
          `${baseUrl}chat/completions`,
          chatRequest({ messages: [] }),
        ),
      ).rejects.toMatchObject({
        failure: { code: 'policy.model_attestation_required' },
      });
      expect(gateway.state).toMatchObject({
        metadataModels: [model],
        modelAttestationRequests: 0,
        completionRequests: 0,
      });
    });

    test.each(['http', 'schema'] as const)(
      'does not fall back when catalog %s fails',
      async (failure) => {
        const gateway = createTestGateway(metadata);
        jest
          .spyOn(globalThis, 'fetch')
          .mockImplementation(async (input, init) => {
            const request = new Request(input, init);
            if (new URL(request.url).pathname.startsWith('/v1/model/')) {
              return failure === 'http'
                ? new Response('', { status: 503 })
                : jsonResponse({ metadata: {} });
            }
            return gateway.fetch(request);
          });
        const client = new InferenceClient({
          ...inferenceClientOptions(gateway),
          e2ee: false,
        });

        await expect(
          client.fetch(
            `${baseUrl}chat/completions`,
            chatRequest({ messages: [] }),
          ),
        ).rejects.toMatchObject({
          failure: {
            code:
              failure === 'http' ? 'api.http_status' : 'api.invalid_response',
          },
        });
        expect(gateway.state.gatewayAttestationRequests).toBe(1);
        expect(gateway.state.modelAttestationRequests).toBe(0);
        expect(gateway.state.completionRequests).toBe(0);
      },
    );
  });

  describe.each(['browser', 'Node'] as const)(
    '%s Gateway authentication boundary',
    (runtime) => {
      test('does not send credentials after rejected Gateway verification and can retry', async () => {
        const gateway = createTestGateway();
        const providerFetch = createSignatureFetch(gateway);
        jest.spyOn(globalThis, 'fetch').mockImplementation(providerFetch);
        const failure = new VerificationError({ code: 'policy.debug_enabled' });
        let rejectGateway = true;
        const options: InferenceClientOptions = {
          ...inferenceClientOptions(gateway),
          apiKey: 'configured-key',
          gatewayVerification: {
            verifiers: {
              tdxQuote: async (quote) => {
                await Promise.resolve();
                if (rejectGateway) throw failure;
                return gateway.tdxQuoteVerifier(quote);
              },
            },
          },
        };
        if (runtime === 'Node') mockNodeGatewayAttestation({ gateway });
        const client =
          runtime === 'Node'
            ? new TestNodeInferenceClient(options, providerFetch)
            : new InferenceClient(options);
        for (let attempt = 0; attempt < 2; attempt += 1) {
          await expect(client.verify(model)).rejects.toBe(failure);
          expect(gateway.state.metadataModels).toEqual([]);
          expect(gateway.state.modelAttestationRequests).toBe(0);
          expect(gateway.state.completionRequests).toBe(0);
        }
        rejectGateway = false;
        await client.verify(model);
        const completion = await client.chat.completions.create({
          model,
          messages: [{ role: 'user', content: 'hello after retry' }],
        });
        await client.verifyResponse(completion.id);
        expect(gateway.state.gatewayAttestationRequests).toBe(3);
        expect(gateway.state.completionRequests).toBe(1);
      });
    },
  );

  describe('Node inference client', () => {
    test('waits for Gateway verification before sending model credentials and Chat', async () => {
      const gateway = createTestGateway();
      const unpinnedFetch = jest
        .spyOn(globalThis, 'fetch')
        .mockRejectedValue(new Error('Unexpected unpinned Gateway request'));
      const capturedPeerSpkiFingerprints = mockNodeGatewayAttestation({
        gateway,
      });
      let releaseGatewayVerification: () => void = () => {};
      const gatewayVerificationPending = new Promise<void>((resolve) => {
        releaseGatewayVerification = resolve;
      });
      let notifyGatewayStarted: () => void = () => {};
      const gatewayStarted = new Promise<void>((resolve) => {
        notifyGatewayStarted = resolve;
      });
      const client = new TestNodeInferenceClient(
        {
          ...inferenceClientOptions(gateway),
          gatewayVerification: {
            verifiers: {
              tdxQuote: async (quote) => {
                notifyGatewayStarted();
                await gatewayVerificationPending;
                return gateway.tdxQuoteVerifier(quote);
              },
            },
          },
          modelVerification: {
            verifiers: {
              tdxQuote: gateway.tdxQuoteVerifier,
            },
          },
        },
        gateway.fetch,
      );

      const preverification = client.verify(model);
      const completion = client.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'hello model' }],
      });
      await gatewayStarted;
      expect(gateway.state.metadataModels).toEqual([]);
      expect(gateway.state.modelAttestationRequests).toBe(0);
      expect(gateway.state.completionRequests).toBe(0);
      expect(client.pinnedSpkiFingerprints).toEqual([]);

      releaseGatewayVerification();
      const result = await preverification;
      expect(result.gateway.tlsBinding).toEqual({
        kind: 'attested',
        spkiFingerprint: tlsFingerprint,
      });
      await completion;

      expect(capturedPeerSpkiFingerprints).toEqual([true]);
      expect(client.pinnedSpkiFingerprints).toEqual([tlsFingerprint]);
      expect(gateway.state.gatewayAttestationIncludeSpkiFingerprints).toEqual([
        true,
      ]);
      expect(gateway.state.gatewayAttestationRequests).toBe(1);
      expect(gateway.state.modelAttestationRequests).toBe(1);
      expect(gateway.state.completionRequests).toBe(1);
      expect(unpinnedFetch).not.toHaveBeenCalled();
    });

    test('uses the pinned transport for model evidence, completion, and its response signature', async () => {
      const gateway = createTestGateway();
      const providerFetch = createSignatureFetch(gateway);
      const pinnedPaths: string[] = [];
      const pinnedFetch: typeof globalThis.fetch = async (input, init) => {
        const url =
          input instanceof Request ? input.url : new URL(input).toString();
        pinnedPaths.push(new URL(url).pathname);
        return providerFetch(input, init);
      };
      jest.spyOn(globalThis, 'fetch').mockImplementation(async () => {
        throw new Error('Unexpected unpinned Gateway request');
      });
      mockNodeGatewayAttestation({ gateway });
      const client = new TestNodeInferenceClient(
        inferenceClientOptions(gateway),
        pinnedFetch,
      );

      const response = await client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
      );
      await response.text();
      await client.verifyResponse('chatcmpl-test');

      expect(client.pinnedSpkiFingerprints).toEqual([tlsFingerprint]);
      expect(pinnedPaths).toEqual([
        `/v1/model/${model}`,
        '/v1/attestation/report',
        '/v1/chat/completions',
        '/v1/signature/chatcmpl-test',
      ]);
    });

    test('can disable Gateway TLS binding for an aggregator or proxy', async () => {
      const gateway = createTestGateway();
      jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
      const capturedPeerSpkiFingerprints = mockNodeGatewayAttestation({
        gateway,
      });
      const client = new NodeInferenceClient({
        ...inferenceClientOptions(gateway),
        gatewayVerification: {
          includeSpkiFingerprint: false,
          verifiers: { tdxQuote: gateway.tdxQuoteVerifier },
        },
      });

      await client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
      );

      expect(capturedPeerSpkiFingerprints).toEqual([false]);
      expect(gateway.state.gatewayAttestationIncludeSpkiFingerprints).toEqual([
        false,
      ]);
      expect(gateway.state.completionRequests).toBe(1);
    });

    test('blocks the completion when the Gateway TLS peer does not match', async () => {
      const gateway = createTestGateway();
      const unpinnedFetch = jest
        .spyOn(globalThis, 'fetch')
        .mockRejectedValue(new Error('Unexpected unpinned Gateway request'));
      const peerSpkiFingerprint = '44'.repeat(32);
      mockNodeGatewayAttestation({
        gateway,
        peerSpkiFingerprint,
      });
      const client = new TestNodeInferenceClient(
        inferenceClientOptions(gateway),
        gateway.fetch,
      );

      await expect(
        client.fetch(
          `${baseUrl}chat/completions`,
          chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
        ),
      ).rejects.toMatchObject({
        failure: { code: 'binding.spki_fingerprint_mismatch' },
      });
      // A rejected peer is never used for authenticated evidence requests.
      expect(client.pinnedSpkiFingerprints).toEqual([]);
      expect(gateway.state.metadataModels).toEqual([]);
      expect(gateway.state.modelAttestationRequests).toBe(0);
      expect(gateway.state.completionRequests).toBe(0);
      expect(unpinnedFetch).not.toHaveBeenCalled();
    });

    test('requires an observed TLS fingerprint before fetching model evidence', async () => {
      const gateway = createTestGateway();
      const prototype =
        NodeAttestationClient.prototype as unknown as NodeAttestationClientPrototype;
      jest
        .spyOn(prototype, 'requestGatewayAttestation')
        .mockImplementation(async (request) => ({
          response: await gateway.fetch(request),
        }));
      const client = new TestNodeInferenceClient(
        inferenceClientOptions(gateway),
        gateway.fetch,
      );

      await expect(client.verify(model)).rejects.toMatchObject({
        failure: { code: 'binding.spki_fingerprint_required' },
      });
      expect(client.pinnedSpkiFingerprints).toEqual([]);
      expect(gateway.state.metadataModels).toEqual([]);
      expect(gateway.state.modelAttestationRequests).toBe(0);
      expect(gateway.state.completionRequests).toBe(0);
    });
  });
});

describe('System One decisions', () => {
  afterEach(() => {
    jest.restoreAllMocks();
    jest.useRealTimers();
  });

  const decisionRequest = {
    model,
    state: { message: 'Charged twice — please help 🌎' },
    questions: {
      billing: {
        type: 'noul' as const,
        instructions: 'Is this about billing?',
      },
      team: {
        type: 'choice' as const,
        instructions: { task: 'Choose the team that should handle this.' },
        criteria: { billing: null, support: 'Other issues' },
      },
      urgency: {
        type: 'score' as const,
        instructions: ['Rate the urgency.', { context: 'Customer support' }],
        criteria: ['Low', 'High'],
      },
    },
  };
  const decisionResponse = {
    id: 'decision-receipt',
    model,
    answers: {
      billing: { type: 'noul', noul: 0.98 },
      team: {
        type: 'choice',
        choice: 'billing',
        confidence: 0.9,
        probabilities: { billing: 0.9, support: 0.1 },
      },
      urgency: {
        type: 'score',
        score: 0.6,
        confidence: 0.7,
        probabilities: { '0': 0.4, '1': 0.6 },
        legend: { '0': 'Low', '1': 'High' },
      },
    },
    usage: { input_tokens: 12, output_tokens: 3 },
    future_field: 'preserved',
  };

  type DecisionGatewayParams = {
    tee?: boolean;
    secondSigner?: boolean;
    tamper?: boolean;
    missingId?: boolean;
    encoding?: string;
    decisionId?: string;
    malformed?: boolean;
    status?: number;
    failSignatureOnce?: boolean;
    unavailableSignatureOnce?: boolean;
    omitBodyId?: boolean;
    unknownSigner?: boolean;
    includeModelPublicKey?: boolean;
    response?: Record<string, unknown>;
  };

  function decisionGateway({
    tee = false,
    secondSigner = false,
    tamper = false,
    missingId = false,
    encoding,
    decisionId = 'decision-receipt',
    malformed = false,
    status = 200,
    failSignatureOnce = false,
    unavailableSignatureOnce = false,
    omitBodyId = false,
    unknownSigner = false,
    includeModelPublicKey = true,
    response = decisionResponse,
  }: DecisionGatewayParams = {}) {
    const gateway = createTestGateway({
      providerType: tee ? 'vllm' : 'external',
      attestationSupported: tee,
      includeModelPublicKey,
      includeSecondModelAttestation: secondSigner,
    });
    const chatFetch = createSignatureFetch(gateway);
    const requests: Request[] = [];
    const signaturePaths: string[] = [];
    const receipts = new Map<string, Record<string, string>>();
    const fetch: typeof globalThis.fetch = async (input, init) => {
      const request = new Request(input, init);
      const url = new URL(request.url);
      if (url.pathname === '/v1/systemone') {
        gateway.expectRequestHeader(request);
        requests.push(request.clone());
        const id = fixtureId(decisionId, requests.length);
        const requestBytes = new Uint8Array(await request.arrayBuffer());
        const responseText = `${JSON.stringify({ ...response, ...(omitBodyId ? { id: undefined } : {}) }, null, 2)}\n`;
        const responseBytes = new TextEncoder().encode(responseText);
        let receipt = tee
          ? gateway.createProviderSignature(requestBytes, responseBytes)
          : gateway.createGatewaySignature(requestBytes, responseBytes);
        if (secondSigner || unknownSigner) {
          receipt = {
            ...receipt,
            signing_address: keyHex(keyPair(3).publicKey),
            signature: keyHex(
              nacl.sign.detached(
                Buffer.from(receipt.text),
                keyPair(3).secretKey,
              ),
            ),
          };
        }
        receipts.set(id, receipt);
        return new Response(
          malformed
            ? '{}'
            : tamper
              ? responseText.replace('0.98', '0.01')
              : responseText,
          {
            status,
            headers: {
              'content-type': 'application/json',
              ...(encoding ? { 'content-encoding': encoding } : {}),
              ...(missingId ? {} : { 'x-generation-id': id }),
            },
          },
        );
      }
      const receipt = receipts.get(
        decodeURIComponent(url.pathname.slice('/v1/signature/'.length)),
      );
      if (url.pathname.startsWith('/v1/signature/') && receipt !== undefined) {
        gateway.expectRequestHeader(request);
        expect(url.searchParams.get('signing_algo')).toBe('ed25519');
        signaturePaths.push(url.pathname);
        if (failSignatureOnce && signaturePaths.length === 1)
          return new Response('', { status: 404 });
        if (unavailableSignatureOnce && signaturePaths.length === 1)
          return jsonResponse({
            error_code: 'not_found',
            message: 'Receipt not yet available',
          });
        return jsonResponse(receipt);
      }
      return chatFetch(request);
    };
    return { gateway, fetch, requests, signaturePaths };
  }

  function officialClient(client: { fetch: typeof globalThis.fetch }) {
    return new TypeSafeClient({
      apiKey: 'external-key',
      baseURL: 'https://gateway.test',
      fetch: client.fetch,
      compression: false,
      retry: { maxRetries: 0 },
      timeout: 60_000,
    });
  }

  const officialRequest = {
    model,
    state: { message: 'Charged twice — please help 🌎' },
    questions: {
      billing: noul('Is this about billing?'),
      team: choice('Choose a team.', {
        billing: null,
        support: 'Other issues',
      }),
      urgency: score('Rate the urgency.', ['Low', 'High']),
    },
  };

  const imagePart = {
    type: 'image_url',
    image_url: { url: 'data:image/png;base64,ZmFrZS1pbWFnZQ==' },
  };
  const imageRequest = {
    model,
    state: { canvas: imagePart },
    questions: {
      region: {
        type: 'box' as const,
        instructions: ['Locate the rectangle', imagePart],
      },
      present: {
        type: 'noul' as const,
        instructions: 'Does the canvas match?',
        criteria: { true: imagePart },
      },
    },
  };
  const boxBounds = { top: 0.31, bottom: 0.69, left: 0.25, right: 0.75 };

  test.each([undefined, null, 0.82])(
    'preserves JSON images and verifies Box receipts with confidence %s',
    async (confidence) => {
      const answer = {
        type: 'box',
        box: { ...boxBounds, future: 'preserved' },
        ...(confidence === undefined ? {} : { confidence }),
        future: { preserved: true },
      };
      const response = {
        ...decisionResponse,
        answers: { region: answer, present: { type: 'noul', noul: 0.98 } },
      };
      const fixture = decisionGateway({ response });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const result = await client.systemone.create(imageRequest);
      expect(await fixture.requests[0].json()).toEqual(imageRequest);
      expect(result.data.answers.region).toEqual(answer);
      if (result.data.answers.region.type !== 'box')
        throw new Error('expected box');
      result.data.answers.region.box.top = 0;
      await expect(
        client.verifyResponse(result.decisionId),
      ).resolves.toMatchObject({
        signatureKind: 'gateway',
      });
      expect(fixture.requests).toHaveLength(1);
    },
  );

  test('TypeSafe SDK forwards OpenRouter image parts and verifies Box receipts', async () => {
    const fixture = decisionGateway({
      response: {
        ...decisionResponse,
        answers: { region: { type: 'box', box: boxBounds, confidence: 0.82 } },
      },
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const request = {
      model,
      state: [imagePart],
      questions: { region: box('Locate the rectangle') },
    };
    const { data, response } = await officialClient(client)
      .systemOne(request)
      .withResponse();
    expect(await fixture.requests[0].json()).toEqual(request);
    expect(data.answers.region.box).toEqual(boxBounds);
    const id = response.headers.get('x-generation-id');
    if (!id) throw new Error('missing receipt ID');
    await expect(client.verifyResponse(id)).resolves.toMatchObject({
      signatureKind: 'gateway',
    });
    expect(fixture.requests).toHaveLength(1);
  });

  test.each(['native', 'fetch'])(
    '%s preserves JSON assets, reference strings, and receipt bytes',
    async (entrypoint) => {
      const request = {
        model,
        assets: {
          '<photo>': { format: 'png', data_base64: 'ZmFrZS1pbWFnZQ==' },
        },
        state: { '<photo>': ['<photo>', imagePart] },
        questions: {
          region: { type: 'box', instructions: 'Locate <photo> — now' },
          match: {
            type: 'score',
            instructions: 'Rate the match.',
            criteria: ['Different', '<photo>'],
          },
        },
      } satisfies SystemOneRequest;
      const legend = { '0': 'Different', '1': '<photo>' };
      const fixture = decisionGateway({
        response: {
          ...decisionResponse,
          answers: {
            region: { type: 'box', box: boxBounds },
            match: {
              type: 'score',
              score: 1,
              confidence: 0.9,
              probabilities: { '0': 0.1, '1': 0.9 },
              legend,
            },
          },
        },
      });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const body =
        entrypoint === 'native'
          ? JSON.stringify(request)
          : `${JSON.stringify(request, null, 2)}\n`;
      let id: string;
      if (entrypoint === 'native') {
        const result = await client.systemone.create(request);
        expect(result.data.answers.match).toMatchObject({ legend });
        id = result.decisionId;
      } else {
        const response = await client.fetch(`${baseUrl}systemone`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body,
        });
        expect((await response.json()).answers.match.legend).toEqual(legend);
        id = response.headers.get('x-generation-id') ?? '';
      }
      expect(await fixture.requests[0].text()).toBe(body);
      await expect(client.verifyResponse(id)).resolves.toMatchObject({
        signatureKind: 'gateway',
      });
      expect(fixture.requests).toHaveLength(1);
    },
  );

  test.each([
    { type: 'box' },
    { type: 'box', box: null },
    { type: 'box', box: { bottom: 1, left: 0, right: 1 } },
    ...[null, true, '0.31'].map((top) => ({
      type: 'box',
      box: { ...boxBounds, top },
    })),
    { type: 'box', box: boxBounds, confidence: '0.82' },
  ])(
    'rejects malformed Box answer %j without retaining a receipt',
    async (answer) => {
      const fixture = decisionGateway({
        response: {
          ...decisionResponse,
          answers: { region: answer },
        },
      });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      await expect(client.systemone.create(imageRequest)).rejects.toMatchObject(
        {
          failure: { code: 'api.invalid_response' },
        },
      );
      await expect(
        client.verifyResponse('decision-receipt'),
      ).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });
      expect(fixture.requests).toHaveLength(1);
    },
  );

  test.each(['native', 'official'])(
    '%s System One client verifies a response decoded by Fetch',
    async (api) => {
      const fixture = decisionGateway({ encoding: 'br' });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      let id: string;
      if (api === 'native') {
        const result = await client.systemone.create(decisionRequest);
        expect(result.data).toEqual(decisionResponse);
        id = result.decisionId;
      } else {
        const { data, response } = await officialClient(client)
          .systemOne(officialRequest)
          .withResponse();
        expect(data.answers.billing.noul).toBe(0.98);
        expect(response.headers.has('content-encoding')).toBe(false);
        id = response.headers.get('x-generation-id') ?? '';
      }
      expect(id).toBe('decision-receipt');
      await expect(client.verifyResponse(id)).resolves.toMatchObject({
        id,
        signatureKind: 'gateway',
      });
      expect(fixture.requests).toHaveLength(1);
    },
  );

  test.each([false, true])(
    'TypeSafe SDK uses the pinned transport and header receipt (provider TEE: %s)',
    async (tee) => {
      const fixture = decisionGateway({
        tee,
        includeModelPublicKey: true,
        decisionId: 'header-receipt',
      });
      mockNodeGatewayAttestation({ gateway: fixture.gateway });
      const unpinned = jest
        .spyOn(globalThis, 'fetch')
        .mockRejectedValue(new Error('Must use pinned transport'));
      const client = new TestNodeInferenceClient(
        {
          ...inferenceClientOptions(fixture.gateway),
          e2ee: false,
          apiKey: 'owner-key',
        },
        fixture.fetch,
      );
      const typesafe = officialClient(client);
      const { data, response, requestId } = await typesafe
        .systemOne(officialRequest, {
          headers: { 'x-model-pub-key': 'stale', 'x-client-pub-key': 'stale' },
        })
        .withResponse();
      expect(data.answers.billing.noul).toBe(0.98);
      expect(data.answers.team.choice).toBe('billing');
      expect(data.answers.urgency.score).toBe(0.6);
      expect(requestId).toBeUndefined(); // Upstream request ID is not the NEAR receipt.
      Object.assign(data.answers.billing, { noul: 0 });
      const id = response.headers.get('x-generation-id');
      expect(id).toBe('header-receipt');
      if (id === null) throw new Error('Missing receipt ID');
      const verified = await client.verifyResponse(id);
      expect(verified.signatureKind).toBe(tee ? 'provider_tee' : 'gateway');
      await expect(
        client.verifyResponse('decision-receipt'),
      ).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });
      await typesafe.systemOne(officialRequest);
      expect(fixture.gateway.state.gatewayAttestationRequests).toBe(1);
      expect(fixture.requests).toHaveLength(2);
      for (const request of fixture.requests) {
        expect(request.headers.get('authorization')).toBe('Bearer owner-key');
        expect(request.headers.get('x-model-pub-key')).toBe(
          tee ? keyHex(keyPair(2).publicKey) : null,
        );
        expect(request.headers.has('x-client-pub-key')).toBe(false);
        expect(request.headers.get('accept-encoding')).toBe('identity');
        expect(request.headers.get('x-no-aliasing')).toBe('true');
        expect(JSON.parse(await request.text())).toEqual(officialRequest);
      }
      expect(unpinned).not.toHaveBeenCalled();
      expect(client.pinnedSpkiFingerprints).toEqual([tlsFingerprint]);
    },
  );

  test.each(['tamper', 'signer'])(
    'TypeSafe SDK receipt rejects %s without repeating inference',
    async (fault) => {
      const fixture = decisionGateway({
        tee: true,
        includeModelPublicKey: true,
        tamper: fault === 'tamper',
        secondSigner: fault === 'signer',
        encoding: 'br',
      });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const { response } = await officialClient(client)
        .systemOne(officialRequest)
        .withResponse();
      const id = response.headers.get('x-generation-id');
      if (id === null) throw new Error('Missing receipt ID');
      await expect(client.verifyResponse(id)).rejects.toBeInstanceOf(
        VerificationError,
      );
      expect(fixture.requests).toHaveLength(1);
    },
  );

  test.each(['status', 'id'])(
    'TypeSafe SDK surfaces %s failures without retries',
    async (fault) => {
      const fixture = decisionGateway({
        status: fault === 'status' ? 503 : 200,
        missingId: fault === 'id',
      });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      await expect(
        officialClient(client).systemOne(officialRequest),
      ).rejects.toMatchObject({
        cause: {
          failure: {
            code:
              fault === 'status' ? 'api.http_status' : 'api.invalid_response',
          },
        },
      });
      await expect(
        client.verifyResponse('decision-receipt'),
      ).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });
      expect(fixture.requests).toHaveLength(1);
      expect(fixture.signaturePaths).toHaveLength(0);
    },
  );

  test('TypeSafe SDK fails before inference when model key verification fails', async () => {
    const fixture = decisionGateway({
      tee: true,
      includeModelPublicKey: false,
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    await expect(
      officialClient(client).systemOne(officialRequest),
    ).rejects.toMatchObject({
      cause: { failure: { code: 'e2ee.model_public_key_required' } },
    });
    expect(fixture.requests).toHaveLength(0);
    expect(fixture.gateway.state.gatewayAttestationRequests).toBe(1);
  });

  test.each(['e2ee', 'ohttp'])(
    'TypeSafe SDK rejects %s before I/O',
    async (option) => {
      const fixture = decisionGateway();
      const network = jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
        [option]: true,
      });
      await expect(
        officialClient(client).systemOne(officialRequest),
      ).rejects.toMatchObject({
        cause: { failure: { code: 'api.invalid_input' } },
      });
      expect(network).not.toHaveBeenCalled();
    },
  );

  test('raw System One preserves JSON whitespace and query parameters', async () => {
    const fixture = decisionGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const body = `\n${JSON.stringify(officialRequest, null, 2)}\n`;
    const response = await client.fetch(`${baseUrl}systemone?trace=test`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body,
    });
    const id = response.headers.get('x-generation-id');
    if (id === null) throw new Error('Missing receipt ID');
    await client.verifyResponse(id);
    expect(await fixture.requests[0].text()).toBe(body);
    expect(new URL(fixture.requests[0].url).searchParams.get('trace')).toBe(
      'test',
    );
  });

  test.each([
    ['GET', `${baseUrl}systemone`, {}, undefined],
    ['POST', 'https://other.test/v1/systemone', {}, '{}'],
    ['POST', `${baseUrl}responses`, {}, '{}'],
    [
      'POST',
      `${baseUrl}systemone`,
      { 'content-type': 'multipart/form-data' },
      '{}',
    ],
    [
      'POST',
      `${baseUrl}systemone`,
      { 'content-type': 'application/json', 'content-encoding': 'zstd' },
      'compressed',
    ],
    [
      'POST',
      `${baseUrl}systemone`,
      { 'content-type': 'application/json' },
      '{',
    ],
    [
      'POST',
      `${baseUrl}systemone`,
      { 'content-type': 'application/json' },
      JSON.stringify({ model, stream: false }),
    ],
  ] as const)(
    'rejects unsupported raw System One input %s %s %j before I/O',
    async (method, url, headers, body) => {
      const fixture = decisionGateway();
      const network = jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      await expect(
        client.fetch(url, { method, headers, body }),
      ).rejects.toMatchObject({ failure: { code: 'api.invalid_input' } });
      expect(network).not.toHaveBeenCalled();
    },
  );

  test('cancels a stalled System One request body before preflight', async () => {
    const fixture = decisionGateway();
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const controller = new AbortController();
    const reason = new Error('caller cancelled request body');
    let ready!: () => void;
    const reading = new Promise<void>((resolve) => {
      ready = resolve;
    });
    const cancel = jest.fn();
    const init = {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      signal: controller.signal,
      duplex: 'half',
      body: new ReadableStream<Uint8Array>({
        start(stream) {
          stream.enqueue(
            new TextEncoder().encode(JSON.stringify(decisionRequest)),
          );
        },
        pull: ready,
        cancel,
      }),
    };
    const pending = client.fetch(new Request(`${baseUrl}systemone`, init));
    const rejected = expect(pending).rejects.toBe(reason);
    await reading;
    controller.abort(reason);
    await rejected;
    expect(cancel).toHaveBeenCalledWith(reason);
    expect(fetch).not.toHaveBeenCalled();
  }, 2000);

  test.each(['fetch', 'body'])(
    'preserves a caller abort reason during decision %s',
    async (phase) => {
      const fixture = decisionGateway();
      const controller = new AbortController();
      const reason = new Error('caller cancelled decision');
      let ready!: () => void;
      const started = new Promise<void>((resolve) => {
        ready = resolve;
      });
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(async (input, init) => {
          const request = new Request(input, init);
          if (new URL(request.url).pathname !== '/v1/systemone')
            return fixture.fetch(request);
          if (phase === 'fetch')
            return new Promise<Response>((_, reject) => {
              request.signal.addEventListener(
                'abort',
                () => reject(request.signal.reason),
                { once: true },
              );
              ready();
            });
          return new Response(
            new ReadableStream({
              start(stream) {
                request.signal.addEventListener(
                  'abort',
                  () => stream.error(request.signal.reason),
                  { once: true },
                );
                ready();
              },
            }),
            { headers: { 'x-generation-id': 'cancelled' } },
          );
        });
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const pending = client.systemone.create(decisionRequest, {
        signal: controller.signal,
      });
      const rejected = expect(pending).rejects.toBe(reason);
      await started;
      controller.abort(reason);
      await rejected;
      expect(fixture.signaturePaths).toHaveLength(0);
    },
  );

  test('verifies a decision when multiple reports share the selected signer', async () => {
    const fixture = decisionGateway({ tee: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const request = new Request(input, init);
      const response = await fixture.fetch(request);
      const url = new URL(request.url);
      if (
        url.pathname === '/v1/attestation/report' &&
        url.searchParams.has('model')
      ) {
        const body = await response.json();
        body.model_attestations.push({ ...body.model_attestations[0] });
        return jsonResponse(body);
      }
      return response;
    });
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const preflight = await client.verify(model);
    expect(preflight.models).toHaveLength(2);
    const result = await client.systemone.create(decisionRequest);
    const verified = await client.verifyResponse(result.decisionId);
    expect(verified.attestation).toBe(preflight.models[0]);
    if (verified.signatureKind !== 'provider_tee')
      throw new Error('Expected model receipt');
    expect(verified.attestations).toEqual(preflight.models);
    expect(fixture.requests[0].headers.get('x-model-pub-key')).toBe(
      preflight.models[0].signingPublicKey,
    );
  });

  test('rejects a decision signed by another preflight-verified model key', async () => {
    const fixture = decisionGateway({
      tee: true,
      secondSigner: true,
      includeModelPublicKey: true,
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const result = await client.systemone.create(decisionRequest);
    await expect(
      client.verifyResponse(result.decisionId),
    ).rejects.toMatchObject({
      failure: { code: 'signature.signer_mismatch' },
    });
  });

  test.each([false, true])(
    'verifies exact response bytes (provider TEE: %s) through pinned Node transport',
    async (tee) => {
      const fixture = decisionGateway({ tee });
      mockNodeGatewayAttestation({ gateway: fixture.gateway });
      const unpinned = jest
        .spyOn(globalThis, 'fetch')
        .mockRejectedValue(new Error('Must use pinned transport'));
      const client = new TestNodeInferenceClient(
        {
          ...inferenceClientOptions(fixture.gateway),
          e2ee: false,
          headers: {
            [aggregatorHeader.name]: aggregatorHeader.value,
            'x-model-pub-key': 'stale',
            'x-signing-algo': 'ed25519',
            'x-client-pub-key': 'stale',
            'x-encryption-version': '2',
            'x-encrypt-all-fields': 'true',
          },
        },
        fixture.fetch,
      );
      const result = await client.systemone.create(decisionRequest, {
        headers: {
          'Content-Length': '0',
          'Content-Encoding': 'gzip',
          'Content-MD5': 'old-body',
          Digest: 'sha-256=old-body',
          'Content-Digest': 'sha-256=:old-body:',
          'Repr-Digest': 'sha-256=:old-body:',
        },
      });
      expect(result.data).toMatchObject(decisionResponse);
      expect(result.decisionId).toBe('decision-receipt');
      // Verification is bound to captured bytes even when the displayed value is edited.
      result.data.model = 'caller-edited';
      const verified = await client.verifyResponse(result.decisionId);
      expect(verified.id).toBe(result.decisionId);
      expect(verified.completionId).toBe(result.decisionId);
      expect(verified.signatureKind).toBe(tee ? 'provider_tee' : 'gateway');
      expect(verified.attestation.signer.signingAddress).toBe(
        keyHex(keyPair(tee ? 2 : 1).publicKey),
      );
      expect(await client.verifyResponse(result.decisionId)).toBe(verified);
      expect(fixture.signaturePaths).toEqual([
        '/v1/signature/decision-receipt',
      ]);
      expect(fixture.requests).toHaveLength(1);
      expect(JSON.parse(await fixture.requests[0].text())).toEqual(
        decisionRequest,
      );
      for (const name of [
        'x-signing-algo',
        'x-client-pub-key',
        'x-encryption-version',
        'x-encrypt-all-fields',
        'content-length',
        'content-encoding',
        'content-md5',
        'digest',
        'content-digest',
        'repr-digest',
      ])
        expect(fixture.requests[0].headers.has(name)).toBe(false);
      expect(fixture.requests[0].headers.get('x-model-pub-key')).toBe(
        tee ? keyHex(keyPair(2).publicKey) : null,
      );
      expect(fixture.requests[0].headers.get('x-no-aliasing')).toBe('true');
      expect(client.pinnedSpkiFingerprints).toEqual([tlsFingerprint]);
      expect(unpinned).not.toHaveBeenCalled();
    },
  );

  test('requires a model public key before sending a self-hosted decision', async () => {
    const fixture = decisionGateway({
      tee: true,
      includeModelPublicKey: false,
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    await expect(
      client.systemone.create(decisionRequest),
    ).rejects.toMatchObject({
      failure: { code: 'e2ee.model_public_key_required' },
    });
    expect(fixture.requests).toHaveLength(0);
  });

  test('verifies the Gateway before fetching model evidence for decisions', async () => {
    const fixture = decisionGateway({ tee: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    let releaseGateway!: () => void;
    const gatewayPending = new Promise<void>((resolve) => {
      releaseGateway = resolve;
    });
    let gatewayStarted!: () => void;
    const gatewayReady = new Promise<void>((resolve) => {
      gatewayStarted = resolve;
    });
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
      gatewayVerification: {
        verifiers: {
          tdxQuote: async (quote) => {
            gatewayStarted();
            await gatewayPending;
            return fixture.gateway.tdxQuoteVerifier(quote);
          },
        },
      },
      modelVerification: {
        verifiers: {
          tdxQuote: async (quote) => {
            const verified = await fixture.gateway.tdxQuoteVerifier(quote);
            return verified;
          },
        },
      },
    });

    const decision = client.systemone.create(decisionRequest);
    try {
      await gatewayReady;
      expect(fixture.gateway.state.metadataModels).toEqual([]);
      expect(fixture.gateway.state.modelAttestationRequests).toBe(0);
      expect(fixture.requests).toHaveLength(0);
    } finally {
      releaseGateway();
    }
    const result = await decision;
    await client.verifyResponse(result.decisionId);
    expect(fixture.requests).toHaveLength(1);
  });

  test.each([false, true])(
    'rejects tampering (provider TEE: %s)',
    async (tee) => {
      const fixture = decisionGateway({ tee, tamper: true, encoding: 'br' });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const result = await client.systemone.create(decisionRequest);
      await expect(
        client.verifyResponse(result.decisionId),
      ).rejects.toMatchObject({
        failure: { code: 'signature.payload_mismatch' },
      });
      expect(fixture.requests).toHaveLength(1);
    },
  );

  test('retries only a transient receipt lookup, never inference', async () => {
    const fixture = decisionGateway({ failSignatureOnce: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const result = await client.systemone.create(decisionRequest);
    await expect(
      client.verifyResponse(result.decisionId),
    ).rejects.toMatchObject({ retryable: true });
    await expect(
      client.verifyResponse(result.decisionId),
    ).resolves.toMatchObject({
      signatureKind: 'gateway',
    });
    expect(fixture.requests).toHaveLength(1);
    expect(fixture.signaturePaths).toHaveLength(2);
  });

  test('retries an unavailable receipt without repeating inference', async () => {
    const fixture = decisionGateway({ unavailableSignatureOnce: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const result = await client.systemone.create(decisionRequest);
    await expect(
      client.verifyResponse(result.decisionId),
    ).rejects.toMatchObject({
      failure: { code: 'api.completion_signature_unavailable' },
    });
    expect(retainedCapture(client, result.decisionId)).toBeDefined();
    await expect(
      client.verifyResponse(result.decisionId),
    ).resolves.toMatchObject({
      signatureKind: 'gateway',
    });
    expect(fixture.requests).toHaveLength(1);
    expect(fixture.signaturePaths).toHaveLength(2);
    expect(retainedCapture(client, result.decisionId)).toBeUndefined();
  });

  test.each([false, true])(
    'rejects an incompatible Gateway signer before a decision (provider TEE: %s)',
    async (tee) => {
      const fixture = decisionGateway({
        tee,
      });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        signingAlgo: 'ecdsa',
        ohttp: false,
        e2ee: false,
      });
      await expect(
        client.systemone.create(decisionRequest),
      ).rejects.toMatchObject({
        failure: { code: 'signature.signer_mismatch' },
      });
      expect(fixture.requests).toHaveLength(0);
      expect(fixture.signaturePaths).toHaveLength(0);
    },
  );

  test.each(['request', 'response_body'] as const)(
    'classifies a System One %s failure without making it retryable',
    async (reason) => {
      const fixture = decisionGateway();
      const cause = new Error('connection reset');
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(async (input, init) => {
          const url = input instanceof Request ? input.url : String(input);
          const response = await fixture.fetch(input, init);
          if (url.endsWith('/systemone')) {
            if (reason === 'request') throw cause;
            return new Response(
              new ReadableStream({
                start(controller) {
                  controller.error(cause);
                },
              }),
              response,
            );
          }
          return response;
        });
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      await expect(
        client.systemone.create(decisionRequest),
      ).rejects.toMatchObject({
        failure: {
          code: 'api.transport_failed',
          details: { resource: 'systemone', reason },
          retryable: false,
        },
        retryable: false,
        cause,
      });
      expect(fixture.requests).toHaveLength(1);
      expect(fixture.signaturePaths).toHaveLength(0);
    },
  );

  test.each([
    { status: 400, missingId: false, code: 'api.http_status' },
    { status: 200, missingId: true, code: 'api.invalid_response' },
  ])('preserves $code when response cleanup fails', async (scenario) => {
    for (const alreadyErrored of [false, true]) {
      const fixture = decisionGateway(scenario);
      const cause = new Error('response cleanup failed');
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(async (input, init) => {
          const url = input instanceof Request ? input.url : String(input);
          const response = await fixture.fetch(input, init);
          if (url.endsWith('/systemone')) {
            return new Response(
              new ReadableStream({
                start(controller) {
                  if (alreadyErrored) controller.error(cause);
                },
                cancel() {
                  return Promise.reject(cause);
                },
              }),
              response,
            );
          }
          return response;
        });
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      await expect(
        client.systemone.create(decisionRequest),
      ).rejects.toMatchObject({
        name: 'ApiError',
        failure: { code: scenario.code },
        retryable: false,
      });
      expect(fixture.requests).toHaveLength(1);
      expect(fixture.signaturePaths).toHaveLength(0);
    }
  });

  test.each([
    { missingId: true },
    { decisionId: '' },
    { malformed: true },
    { status: 429 },
  ])(
    'rejects invalid/failed responses without replay: %j',
    async (scenario) => {
      const fixture = decisionGateway(scenario);
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      await expect(
        client.systemone.create(decisionRequest),
      ).rejects.toMatchObject({ name: 'ApiError' });
      expect(fixture.requests).toHaveLength(1);
      expect(fixture.signaturePaths).toHaveLength(0);
    },
  );

  test.each([{ e2ee: true }, { e2ee: false, ohttp: true as const }])(
    'rejects encryption before any network request: %j',
    async (options) => {
      const fetch = jest.spyOn(globalThis, 'fetch');
      const client = new InferenceClient({
        baseUrl,
        apiKey: 'test-key',
        ...options,
      });
      await expect(
        client.systemone.create(decisionRequest),
      ).rejects.toMatchObject({ failure: { code: 'api.invalid_input' } });
      expect(fetch).not.toHaveBeenCalled();
    },
  );

  test.each([true, false])(
    'rejects runtime stream=%s before preflight',
    async (stream) => {
      const fetch = jest.spyOn(globalThis, 'fetch');
      const client = new InferenceClient({ baseUrl, apiKey: 'test-key' });
      const request = { ...decisionRequest, stream };

      await expect(client.systemone.create(request)).rejects.toMatchObject({
        failure: { code: 'api.invalid_input' },
      });
      expect(fetch).not.toHaveBeenCalled();
    },
  );

  test('rejects pre-aborted calls before any network request', async () => {
    const fetch = jest.spyOn(globalThis, 'fetch');
    const client = new InferenceClient({ baseUrl, apiKey: 'test-key' });
    const signal = AbortSignal.abort(new Error('cancelled'));
    await expect(
      client.systemone.create(decisionRequest, { signal }),
    ).rejects.toThrow('cancelled');
    expect(fetch).not.toHaveBeenCalled();
  });

  test('enforces deployment policy before sending private state to an external provider', async () => {
    const fixture = decisionGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
      deploymentPolicy: () => undefined,
    });
    await expect(
      client.systemone.create(decisionRequest),
    ).rejects.toMatchObject({
      failure: { code: 'policy.model_attestation_required' },
    });
    expect(fixture.requests).toHaveLength(0);
  });

  test('uses an opaque generation ID when the JSON body has no ID', async () => {
    const decisionId = 'gen:decision.123/result?part=1';
    const fixture = decisionGateway({ omitBodyId: true, decisionId });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const result = await client.systemone.create(decisionRequest);
    expect(result.decisionId).toBe(decisionId);
    expect(result.data.id).toBeUndefined();
    await expect(
      client.verifyResponse(result.decisionId),
    ).resolves.toMatchObject({
      id: decisionId,
      signatureKind: 'gateway',
    });
    expect(fixture.signaturePaths).toEqual([
      `/v1/signature/${encodeURIComponent(decisionId)}`,
    ]);
  });

  test('rejects invalid request headers through the returned promise', async () => {
    const fetch = jest.spyOn(globalThis, 'fetch');
    const client = new InferenceClient({ baseUrl, apiKey: 'test-key' });

    const operation = client.systemone.create(decisionRequest, {
      headers: { 'x-client': 'invalid\nvalue' },
    });

    await expect(operation).rejects.toMatchObject({
      failure: {
        code: 'api.invalid_input',
        details: { field: 'headers', reason: 'invalid_header_value' },
      },
    });
    expect(fetch).not.toHaveBeenCalled();
  });

  test('rejects a provider receipt whose signer has no verified attestation', async () => {
    const fixture = decisionGateway({ tee: true, unknownSigner: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const result = await client.systemone.create(decisionRequest);
    await expect(
      client.verifyResponse(result.decisionId),
    ).rejects.toMatchObject({
      failure: { code: 'signature.signer_mismatch' },
    });
  });

  test('a failed Gateway quote blocks inference', async () => {
    const fixture = decisionGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
      gatewayVerification: {
        verifiers: {
          tdxQuote: () => {
            throw new Error('invalid quote');
          },
        },
      },
    });
    await expect(client.systemone.create(decisionRequest)).rejects.toThrow();
    expect(fixture.requests).toHaveLength(0);
  });

  test.each(['constructor', 'prototype', '__proto__'])(
    'preserves %s as a question name, choice label, and structured context key',
    async (name) => {
      const request: SystemOneRequest = {
        model,
        state: { [name]: 'context' },
        questions: {
          [name]: { type: 'noul', instructions: { [name]: 'description' } },
          action: {
            type: 'choice',
            instructions: 'Choose an action.',
            criteria: { [name]: null, ok: 'Continue' },
          },
        },
      };
      const response = {
        model,
        answers: {
          [name]: { type: 'noul', noul: 0.8 },
          action: {
            type: 'choice',
            choice: name,
            confidence: 0.7,
            probabilities: { [name]: 0.7, ok: 0.3 },
          },
        },
        usage: { input_tokens: 10, output_tokens: 2 },
      };
      const fixture = decisionGateway({ response });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });

      const result = await client.systemone.create(request);
      const sent = await fixture.requests[0].json();
      expect(sent).toEqual(request);
      expect(result.data.answers).toEqual(response.answers);
      const verified = await client.verifyResponse(result.decisionId);
      expect(verified.signatureKind).toBe('gateway');
    },
  );

  test('leaves question business validation to the server', async () => {
    const fixture = decisionGateway({ status: 400 });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });

    await expect(
      client.systemone.create({ ...decisionRequest, questions: {} }),
    ).rejects.toMatchObject({
      failure: { code: 'api.http_status', details: { status: 400 } },
    });
    expect(fixture.requests).toHaveLength(1);
  });

  test.each([undefined, 100])(
    'shares concurrent decision preflight and honors the configured attestation TTL (%s)',
    async (attestationCacheTimeToLiveMs) => {
      const fixture = decisionGateway({ tee: true });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const now = jest.spyOn(Date, 'now').mockReturnValue(0);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
        attestationCacheTimeToLiveMs,
      });
      const ttl = attestationCacheTimeToLiveMs ?? 60 * 60 * 1000;

      await Promise.all([
        client.systemone.create(decisionRequest),
        client.systemone.create(decisionRequest),
      ]);
      now.mockReturnValue(ttl - 1);
      await client.systemone.create(decisionRequest);
      expect(fixture.gateway.state).toMatchObject({
        gatewayAttestationRequests: 1,
        modelAttestationRequests: 1,
        metadataModels: [model],
      });
      now.mockReturnValue(ttl);
      await client.systemone.create(decisionRequest);
      expect(fixture.gateway.state).toMatchObject({
        gatewayAttestationRequests: 2,
        modelAttestationRequests: 2,
        metadataModels: [model, model],
      });
      expect(fixture.requests).toHaveLength(4);
    },
  );

  test('disables decision attestation caching when the TTL is zero', async () => {
    const fixture = decisionGateway({ tee: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
      attestationCacheTimeToLiveMs: 0,
    });
    await client.systemone.create(decisionRequest);
    await client.systemone.create(decisionRequest);
    expect(fixture.gateway.state.gatewayAttestationRequests).toBe(2);
    expect(fixture.gateway.state.modelAttestationRequests).toBe(2);
  });

  test.each(['chat', 'systemone'])(
    'shares Chat and decision verification sessions (%s first)',
    async (first) => {
      const fixture = decisionGateway({
        tee: true,
        includeModelPublicKey: true,
      });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: undefined,
      });
      const order =
        first === 'chat' ? ['chat', 'systemone'] : ['systemone', 'chat'];
      for (const endpoint of [...order, ...order]) {
        if (endpoint === 'chat') {
          await client.verify(model);
          const completion = await client.chat.completions.create({
            model,
            messages: [{ role: 'user', content: 'Hello' }],
          });
          const verified = await client.verifyResponse(completion.id);
          expect(verified.attestation.signer.signingAddress).toBe(
            keyHex(keyPair(2).publicKey),
          );
        } else {
          const result = await client.systemone.create(decisionRequest);
          const verified = await client.verifyResponse(result.decisionId);
          expect(verified.attestation.signer.signingAddress).toBe(
            keyHex(keyPair(2).publicKey),
          );
        }
      }
      expect(fixture.gateway.state.gatewayAttestationRequests).toBe(1);
      expect(fixture.gateway.state.modelAttestationRequests).toBe(1);
      for (const request of fixture.gateway.state.completionRequestsSeen) {
        expect(request.headers.get('x-model-pub-key')).toBe(
          keyHex(keyPair(2).publicKey),
        );
      }
      expect(
        fixture.requests.every(
          (request) =>
            request.headers.get('x-model-pub-key') ===
            keyHex(keyPair(2).publicKey),
        ),
      ).toBe(true);
    },
  );

  test.each([false, true])(
    'clears an in-flight decision (external=%s)',
    async (external) => {
      const fixture = decisionGateway();
      let responseReady!: () => void;
      let resumeResponse!: () => void;
      const ready = new Promise<void>((resolve) => {
        responseReady = resolve;
      });
      const resume = new Promise<void>((resolve) => {
        resumeResponse = resolve;
      });
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(async (input, init) => {
          const response = await fixture.fetch(input, init);
          const url = new URL(
            input instanceof Request ? input.url : input.toString(),
          );
          if (url.pathname === '/v1/systemone') {
            responseReady();
            await resume;
          }
          return response;
        });
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const pending = external
        ? client
            .fetch(new URL('systemone', baseUrl), {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify(decisionRequest),
            })
            .then(async (response) => {
              await response.arrayBuffer();
              return response.headers.get('x-generation-id') ?? '';
            })
        : client.systemone
            .create(decisionRequest)
            .then((result) => result.decisionId);
      await ready;
      client.clearResponseCache();
      resumeResponse();
      await expect(client.verifyResponse(await pending)).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });
      const next = await client.systemone.create(decisionRequest);
      await client.verifyResponse(next.decisionId);
      client.clearResponseCache();
    },
  );

  test('expires decision response records using the shared response TTL', async () => {
    const fixture = decisionGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
      responseCacheTimeToLiveMs: 100,
    });
    jest.useFakeTimers({
      doNotFake: ['nextTick', 'setImmediate', 'queueMicrotask'],
    });
    const result = await client.systemone.create(decisionRequest);
    const verification = client.verifyResponse(result.decisionId);
    expect(client.verifyResponse(result.decisionId)).toBe(verification);
    await verification;
    jest.advanceTimersByTime(99);
    await expect(
      client.verifyResponse(result.decisionId),
    ).resolves.toMatchObject({
      signatureKind: 'gateway',
    });
    jest.advanceTimersByTime(1);
    await expect(
      client.verifyResponse(result.decisionId),
    ).rejects.toMatchObject({
      failure: { code: 'api.completion_not_found' },
    });
    expect(fixture.signaturePaths).toHaveLength(1);
  });

  test('aborts a stalled decision preflight without cancelling another caller', async () => {
    const fixture = decisionGateway();
    const controller = new AbortController();
    let resume!: () => void;
    const blocked = new Promise<void>((resolve) => {
      resume = resolve;
    });
    let notifyStarted!: () => void;
    const started = new Promise<void>((resolve) => {
      notifyStarted = resolve;
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const request = new Request(input, init);
      if (request.url.includes('/attestation/report')) {
        notifyStarted();
        await blocked;
      }
      return fixture.fetch(request);
    });
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const cancelled = client.systemone.create(decisionRequest, {
      signal: controller.signal,
    });
    await started;
    const succeeding = client.systemone.create(decisionRequest);
    const reason = new Error('cancelled while waiting for evidence');
    controller.abort(reason);
    try {
      await expect(cancelled).rejects.toBe(reason);
      expect(fixture.requests).toHaveLength(0);
    } finally {
      resume();
    }
    const result = await succeeding;
    await client.verifyResponse(result.decisionId);
    expect(fixture.requests).toHaveLength(1);
    expect(fixture.gateway.state.gatewayAttestationRequests).toBe(1);
  });
});

describe('native inference retry policy', () => {
  afterEach(() => jest.restoreAllMocks());
  test.each(['chat/completions', 'responses', 'messages'])(
    'does not replay a failed %s request',
    async (endpoint) => {
      const gateway = createTestGateway();
      let inferenceRequests = 0;
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(async (input, init) => {
          const request = new Request(input, init);
          if (new URL(request.url).pathname === `/v1/${endpoint}`) {
            inferenceRequests++;
            return new Response('{"error":{"message":"fixture failure"}}', {
              status: 500,
              headers: { 'content-type': 'application/json' },
            });
          }
          return gateway.fetch(request);
        });
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee: false,
      });
      const call =
        endpoint === 'messages'
          ? client.messages.create({
              model,
              messages: [{ role: 'user', content: 'Hello' }],
              max_tokens: 128,
            })
          : endpoint === 'responses'
            ? client.responses.create({ model, input: 'Hello' })
            : client.chat.completions.create({
                model,
                messages: [{ role: 'user', content: 'Hello' }],
              });
      await expect(call).rejects.toMatchObject({ status: 500 });
      expect(inferenceRequests).toBe(1);
    },
  );
});

describe('Responses API', () => {
  afterEach(() => jest.restoreAllMocks());

  function responsesGateway({
    streaming = false,
    tamper = false,
    providerReceipt = false,
    missingId = false,
    status = 200,
    retrySignature = false,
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
        return new Response(
          new ReadableStream({
            start(controller) {
              for (let i = 0; i < visible.length; i += 7)
                controller.enqueue(visible.subarray(i, i + 7));
              controller.close();
            },
          }),
          {
            status,
            headers: {
              'content-type': streaming
                ? 'text/event-stream'
                : 'application/json',
            },
          },
        );
      }
      if (url.pathname === '/v1/signature/resp_fixture') {
        signatureCalls++;
        if (retrySignature && signatureCalls === 1)
          return new Response('', { status: 503 });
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

  test.each(
    [false, true].flatMap((streaming) =>
      [false, true].flatMap((ohttp) =>
        [false, true].map((external) => ({
          streaming,
          ohttp,
          external,
          tee: !ohttp,
        })),
      ),
    ),
  )('creates and verifies exact bytes: %j', async (scenario) => {
    const fixture = responsesGateway(scenario);
    const endpoint = scenario.ohttp
      ? await createOhttpEndpoint({
          fetch: fixture.fetch,
          signingKey: keyPair(1),
        })
      : undefined;
    jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(endpoint?.fetch ?? fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
      ohttp: scenario.ohttp,
      signingAlgo: 'ed25519',
    });
    const responses = scenario.external
      ? new OpenAI({
          apiKey: 'external',
          baseURL: baseUrl,
          fetch: client.fetch,
        }).responses
      : client.responses;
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
    if (scenario.streaming) {
      const events = [];
      const stream = await responses.create({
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
      const response = await responses.create({ model, input, store: false });
      expect(response.id).toBe('resp_fixture');
      expect(response.output[2]).toMatchObject({
        type: 'function_call',
        arguments: '{"city":"UTF-8 City é € 🌍"}',
      });
    }
    expect(await fixture.requests[0].json()).toMatchObject({
      input,
      store: false,
    });
    await expect(client.verifyResponse('resp_fixture')).resolves.toMatchObject({
      id: 'resp_fixture',
      signatureKind: 'gateway',
    });
    await expect(client.verifyResponse('msg_1')).rejects.toMatchObject({
      failure: { code: 'api.completion_not_found' },
    });
    expect(fixture.requests).toHaveLength(1);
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
    await client.responses.create({ model, input: 'Hello' });
    await expect(client.verifyResponse('resp_fixture')).rejects.toMatchObject({
      failure: { code: 'signature.kind_mismatch' },
    });
  });

  test('retries signature lookup without repeating inference', async () => {
    const fixture = responsesGateway({ retrySignature: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    await client.responses.create({ model, input: 'Hello' });
    await expect(client.verifyResponse('resp_fixture')).rejects.toMatchObject({
      failure: { code: 'api.http_status' },
    });
    await expect(client.verifyResponse('resp_fixture')).resolves.toMatchObject({
      signatureKind: 'gateway',
    });
    expect(fixture.requests).toHaveLength(1);
    expect(fixture.signatureCalls()).toBe(2);
  });

  const responseCreated =
    'event: response.created\ndata: {"type":"response.created","response":{"id":"resp_fixture","status":"in_progress"}}\n\n';
  test.each([
    {
      name: 'completed at EOF',
      ending:
        'event: response.completed\ndata: {"type":"response.completed","response":{"id":"resp_fixture","status":"completed"}}\n\n',
      valid: true,
    },
    {
      name: 'output limit',
      ending:
        'event: response.incomplete\ndata: {"type":"response.incomplete","response":{"id":"resp_fixture","status":"incomplete","incomplete_details":{"reason":"max_output_tokens"}}}\n\n',
      valid: true,
    },
    {
      name: 'failed response',
      ending:
        'event: response.failed\ndata: {"type":"response.failed","response":{"id":"resp_fixture","status":"failed","error":{"code":"server_error","message":"failed"}}}\n\n',
      valid: true,
    },
    {
      name: 'DONE with trailing bytes',
      ending: 'data: [DONE]\n\ndata: not-json\n\n',
      valid: true,
    },
    {
      name: 'conflicting response ID',
      ending:
        'event: response.completed\ndata: {"type":"response.completed","response":{"id":"other","status":"completed"}}\n\n',
      valid: false,
    },
    {
      name: 'stream error',
      ending:
        'event: error\ndata: {"type":"error","error":{"message":"failed"}}\n\n',
      valid: false,
    },
  ])('Responses stream contract: $name', async ({ ending, valid }) => {
    const fixture = responsesGateway({
      streaming: true,
      rawBody: Buffer.from(responseCreated + ending),
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    let body: Buffer | undefined;
    try {
      const response = await client.fetch(
        `${baseUrl}responses`,
        chatRequest({ input: 'Hello', stream: true }),
      );
      body = Buffer.from(await response.arrayBuffer());
    } catch (error) {
      if (valid) throw error;
      expect(error).toBeInstanceOf(ApiError);
    }
    if (valid) {
      expect(body).toEqual(fixture.raw);
      await expect(
        client.verifyResponse('resp_fixture'),
      ).resolves.toMatchObject({ signatureKind: 'gateway' });
      expect(fixture.signatureCalls()).toBe(1);
    } else {
      await expect(
        client.verifyResponse('resp_fixture'),
      ).rejects.toBeInstanceOf(ApiError);
      expect(fixture.signatureCalls()).toBe(0);
    }
    expect(fixture.requests).toHaveLength(1);
  });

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

  test('rejects E2EE, Direct, history and foreign URLs before network I/O', async () => {
    const fixture = responsesGateway();
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(fixture.fetch);
    const options = inferenceClientOptions(fixture.gateway);
    const plain = new InferenceClient({ ...options, e2ee: false });
    const encrypted = new InferenceClient(options);
    const direct = new DirectInferenceClient({ baseUrl, e2ee: false });
    for (const [client, url] of [
      [encrypted, `${baseUrl}responses`],
      [direct, `${baseUrl}responses`],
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

describe('Messages API', () => {
  afterEach(() => jest.restoreAllMocks());

  function messagesGateway({
    streaming = false,
    tamper = false,
    providerReceipt = false,
    missingId = false,
    status = 200,
    retrySignature = false,
    tee = false,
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
            '../../test-fixtures/messages',
            streaming ? 'message.sse' : 'message.json',
          ),
        ),
    );
    const fetch: typeof globalThis.fetch = async (input, init) => {
      const request = new Request(input, init);
      const url = new URL(request.url);
      if (url.pathname === '/v1/messages') {
        gateway.expectRequestHeader(request);
        expect(gateway.state.gatewayAttestationRequests).toBeGreaterThan(0);
        expect(request.headers.get('x-no-aliasing')).toBe('true');
        expect(request.headers.has('x-client-pub-key')).toBe(false);
        expect(request.headers.has('x-model-pub-key')).toBe(false);
        expect(request.headers.has('x-api-key')).toBe(false);
        expect(request.headers.get('anthropic-version')).toBeTruthy();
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
            ? Buffer.from(raw.toString().replace('Hello', 'Altered'))
            : raw;
        return new Response(
          new ReadableStream({
            start(controller) {
              for (let i = 0; i < visible.length; i += 7)
                controller.enqueue(visible.subarray(i, i + 7));
              controller.close();
            },
          }),
          {
            status,
            headers: {
              'content-type': streaming
                ? 'text/event-stream'
                : 'application/json',
            },
          },
        );
      }
      if (url.pathname === '/v1/signature/msg_fixture') {
        signatureCalls++;
        if (retrySignature && signatureCalls === 1)
          return new Response('', { status: 503 });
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

  test('classifies SDK failures wrapped by the native Messages client without I/O', async () => {
    const fixture = messagesGateway();
    const network = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: true,
    });
    let caught: unknown;
    try {
      await client.messages.create({ model, messages: [], max_tokens: 1 });
    } catch (error) {
      caught = error;
    }
    expect(getSdkError(caught)?.failure.code).toBe('api.invalid_input');
    expect(network).not.toHaveBeenCalled();
  });

  const streamCases: { name: string; body: string; valid: boolean }[] =
    JSON.parse(
      readFileSync(
        resolve(__dirname, '../../test-fixtures/messages/streams.json'),
        'utf8',
      ),
    );
  test.each([false, true])(
    'preserves the original receipt after a duplicate ID (stream: %s)',
    async (streaming) => {
      const fixture = messagesGateway({ streaming });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const consume = async () => {
        const response = await client.fetch(
          `${baseUrl}messages`,
          chatRequest({ stream: streaming }),
        );
        return response.text();
      };
      await consume();
      const verified = await client.verifyResponse('msg_fixture');
      await expect(consume()).rejects.toMatchObject({
        failure: { code: 'api.duplicate_completion_id' },
      });
      expect(await client.verifyResponse('msg_fixture')).toBe(verified);
      expect(fixture.signatureCalls()).toBe(1);
      expect(fixture.requests).toHaveLength(2);
    },
  );

  test.each([false, true])(
    'disables receipt retention with zero TTL (stream: %s)',
    async (streaming) => {
      const fixture = messagesGateway({ streaming });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
        responseCacheTimeToLiveMs: 0,
      });
      for (let index = 0; index < 2; index += 1) {
        const response = await client.fetch(
          `${baseUrl}messages`,
          chatRequest({ stream: streaming }),
        );
        await response.text();
        await expect(
          client.verifyResponse('msg_fixture'),
        ).rejects.toMatchObject({
          failure: { code: 'api.completion_not_found' },
        });
      }
      expect(fixture.signatureCalls()).toBe(0);
    },
  );

  test.each([false, true])(
    'expires receipts before delayed cleanup and allows ID reuse (stream: %s)',
    async (streaming) => {
      const fixture = messagesGateway({ streaming });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const now = jest.spyOn(Date, 'now').mockReturnValue(1000);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
        responseCacheTimeToLiveMs: 100,
      });
      const consume = async () => {
        const response = await client.fetch(
          `${baseUrl}messages`,
          chatRequest({ stream: streaming }),
        );
        await response.text();
      };
      await consume();
      await client.verifyResponse('msg_fixture');
      now.mockReturnValue(1100);
      await expect(client.verifyResponse('msg_fixture')).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });
      await consume();
      await client.verifyResponse('msg_fixture');
      expect(fixture.signatureCalls()).toBe(2);
    },
  );

  test.each(streamCases)('Messages stream receipt: $name', async (scenario) => {
    const fixture = messagesGateway({
      streaming: true,
      rawBody: Buffer.from(scenario.body),
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    let body: string | undefined;
    try {
      const response = await client.fetch(
        `${baseUrl}messages`,
        chatRequest({ stream: true }),
      );
      body = Buffer.from(await response.arrayBuffer()).toString('utf8');
    } catch (error) {
      if (scenario.valid) throw error;
      expect(error).toBeInstanceOf(ApiError);
    }
    if (scenario.valid) {
      expect(body).toBe(scenario.body);
      await expect(client.verifyResponse('msg_fixture')).resolves.toMatchObject(
        { signatureKind: 'gateway' },
      );
    } else {
      await expect(client.verifyResponse('msg_fixture')).rejects.toBeInstanceOf(
        ApiError,
      );
      expect(fixture.signatureCalls()).toBe(0);
    }
    expect(fixture.requests).toHaveLength(1);
  });

  test.each(
    [false, true].flatMap((streaming) =>
      [false, true].flatMap((ohttp) =>
        [false, true].map((external) => ({
          streaming,
          ohttp,
          external,
          tee: false,
        })),
      ),
    ),
  )('creates and verifies exact bytes: %j', async (scenario) => {
    const fixture = messagesGateway(scenario);
    const endpoint = scenario.ohttp
      ? await createOhttpEndpoint({
          fetch: fixture.fetch,
          signingKey: keyPair(1),
        })
      : undefined;
    jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(endpoint?.fetch ?? fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
      ohttp: scenario.ohttp,
      signingAlgo: 'ed25519',
    });
    const api = scenario.external
      ? new Anthropic({
          apiKey: 'external',
          maxRetries: 0,
          baseURL: new URL('..', baseUrl).toString(),
          fetch: client.fetch,
        }).messages
      : client.messages;
    const messages: Anthropic.MessageParam[] = [
      {
        role: 'assistant',
        content: [
          { type: 'tool_use', id: 'prior', name: 'weather', input: {} },
        ],
      },
      {
        role: 'user',
        content: [
          {
            type: 'tool_result',
            tool_use_id: 'prior',
            content: '{"temperature":20}',
          },
        ],
      },
    ];
    if (scenario.streaming) {
      const events = [];
      const stream = await api.create({
        model,
        messages,
        max_tokens: 128,
        stream: true,
      });
      for await (const event of stream) events.push(event);
      expect(events.map((event) => event.type)).toContain(
        'content_block_delta',
      );
      expect(events.at(-1)).toMatchObject({
        type: 'message_stop',
      });
    } else {
      const response = await api.create({ model, messages, max_tokens: 128 });
      expect(response.id).toBe('msg_fixture');
      expect(response.content[1]).toMatchObject({
        type: 'tool_use',
        input: { city: 'Beijing' },
      });
    }
    expect(await fixture.requests[0].json()).toMatchObject({
      messages,
      max_tokens: 128,
    });
    await expect(client.verifyResponse('msg_fixture')).resolves.toMatchObject({
      id: 'msg_fixture',
      signatureKind: 'gateway',
    });
    await expect(client.verifyResponse('toolu_fixture')).rejects.toMatchObject({
      failure: { code: 'api.completion_not_found' },
    });
    expect(fixture.requests).toHaveLength(1);
    if (endpoint)
      expect(
        endpoint.requests.some(
          (request) => new URL(request.url).pathname === '/ohttp',
        ),
      ).toBe(true);
  });

  test('preserves Node TLS pinning for Messages', async () => {
    const fixture = messagesGateway();
    mockNodeGatewayAttestation({ gateway: fixture.gateway });
    const client = new TestNodeInferenceClient(
      { ...inferenceClientOptions(fixture.gateway), e2ee: false },
      fixture.fetch,
    );
    const response = await client.messages.create({
      model,
      messages: [{ role: 'user', content: 'Hello' }],
      max_tokens: 128,
    });
    await expect(client.verifyResponse(response.id)).resolves.toMatchObject({
      signatureKind: 'gateway',
    });
    expect(client.pinnedSpkiFingerprints).toEqual([tlsFingerprint]);
  });

  test.each([false, true])(
    'rejects tampered bytes (stream: %s)',
    async (streaming) => {
      const fixture = messagesGateway({ streaming, tamper: true });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const response = await client.fetch(
        `${baseUrl}messages`,
        chatRequest({ input: 'Hello', stream: streaming }),
      );
      await response.text();
      await expect(client.verifyResponse('msg_fixture')).rejects.toMatchObject({
        failure: { code: 'signature.payload_mismatch' },
      });
    },
  );

  test('requires a Gateway receipt even when model evidence was verified', async () => {
    const fixture = messagesGateway({ providerReceipt: true, tee: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    await client.messages.create({
      model,
      messages: [{ role: 'user', content: 'Hello' }],
      max_tokens: 128,
    });
    await expect(client.verifyResponse('msg_fixture')).rejects.toMatchObject({
      failure: { code: 'signature.kind_mismatch' },
    });
  });

  test('retries signature lookup without repeating inference', async () => {
    const fixture = messagesGateway({ retrySignature: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    await client.messages.create({
      model,
      messages: [{ role: 'user', content: 'Hello' }],
      max_tokens: 128,
    });
    await expect(client.verifyResponse('msg_fixture')).rejects.toMatchObject({
      failure: { code: 'api.http_status' },
    });
    await expect(client.verifyResponse('msg_fixture')).resolves.toMatchObject({
      signatureKind: 'gateway',
    });
    expect(fixture.requests).toHaveLength(1);
    expect(fixture.signatureCalls()).toBe(2);
  });

  test.each([false, true])(
    'rejects messages without a response ID (stream: %s)',
    async (streaming) => {
      const fixture = messagesGateway({ streaming, missingId: true });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const response = await client.fetch(
        `${baseUrl}messages`,
        chatRequest({ input: 'Hello', stream: streaming }),
      );
      await expect(response.text()).rejects.toMatchObject({
        failure: { code: 'api.invalid_response' },
      });
    },
  );

  test('passes HTTP errors through without creating a receipt', async () => {
    const fixture = messagesGateway({ status: 400 });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    await expect(
      client.messages.create({
        model,
        messages: [{ role: 'user', content: 'Hello' }],
        max_tokens: 128,
      }),
    ).rejects.toMatchObject({ status: 400 });
    await expect(client.verifyResponse('msg_fixture')).rejects.toMatchObject({
      failure: { code: 'api.completion_not_found' },
    });
  });

  test('rejects E2EE, Direct, history and foreign URLs before network I/O', async () => {
    const fixture = messagesGateway();
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(fixture.fetch);
    const options = inferenceClientOptions(fixture.gateway);
    const plain = new InferenceClient({ ...options, e2ee: false });
    const encrypted = new InferenceClient(options);
    const direct = new DirectInferenceClient({ baseUrl, e2ee: false });
    for (const [client, url] of [
      [encrypted, `${baseUrl}messages`],
      [direct, `${baseUrl}messages`],
      [plain, `${baseUrl}messages/msg_fixture`],
      [plain, 'https://other.test/v1/messages'],
    ] as const) {
      await expect(
        client.fetch(url, chatRequest({ input: 'Hello' })),
      ).rejects.toMatchObject({ failure: { code: 'api.invalid_input' } });
    }
    expect(fetch).not.toHaveBeenCalled();
  });

  const errorHeaderStream =
    'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_fixture"}}\n\nevent: error\ndata: {"type":"message_stop"}\n\n';

  test.each([
    errorHeaderStream,
    'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_fixture"}}\n\nevent:error\ndata: {"error":{"type":"overloaded_error"}}\n\nevent: message_stop\ndata: {"type":"message_stop"}\n\n',
    'event: message_start\r\ndata: {"type":"message_start","message":{"id":"msg_fixture"}}\r\n\r\nevent: ping\r\ndata: {"type":"message_stop"}\r\n\r\n',
    'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_fixture"}}\n\n',
    'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_fixture"}}\n\nevent: error\ndata: {"type":"error","error":{"type":"overloaded_error"}}\n\nevent: message_stop\ndata: {"type":"message_stop"}\n\n',
    'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_fixture"}}\n\nevent: message_stop\ndata: {"type":"message_stop"}',
    'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_fixture"}}\n\nevent: message_start\ndata: {"type":"message_start","message":{"id":"other"}}\n\nevent: message_stop\ndata: {"type":"message_stop"}\n\n',
  ])('does not verify incomplete or failed streams: %s', async (raw) => {
    const fixture = messagesGateway({
      streaming: true,
      rawBody: Buffer.from(raw),
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const response = await client.fetch(
      `${baseUrl}messages`,
      chatRequest({ stream: true }),
    );
    await response.text();
    await expect(client.verifyResponse('msg_fixture')).rejects.toMatchObject({
      failure: { code: 'api.invalid_response' },
    });
    expect(fixture.signatureCalls()).toBe(0);
    expect(fixture.requests).toHaveLength(1);
  });

  test('cannot verify after the Anthropic SDK rejects an error header', async () => {
    const fixture = messagesGateway({
      streaming: true,
      rawBody: Buffer.from(errorHeaderStream),
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const stream = await client.messages.create({
      model,
      max_tokens: 16,
      messages: [{ role: 'user', content: 'Hello' }],
      stream: true,
    });
    await expect(
      (async () => {
        for await (const event of stream) {
          expect(event.type).toBe('message_start');
        }
      })(),
    ).rejects.toBeInstanceOf(Anthropic.APIError);
    await expect(client.verifyResponse('msg_fixture')).rejects.toMatchObject({
      failure: { code: 'api.invalid_response' },
    });
    expect(fixture.signatureCalls()).toBe(0);
    expect(fixture.requests).toHaveLength(1);
  });

  test('preserves custom prefixes and Anthropic headers', async () => {
    const client = new InferenceClient({
      apiKey: 'test',
      baseUrl: 'https://gateway.test/custom/api/',
      headers: { 'anthropic-version': '2026-10-21' },
    });
    const fetch = jest
      .spyOn(client, 'fetch')
      .mockImplementation(async () =>
        jsonResponse({ id: 'msg_custom', type: 'message', content: [] }),
      );
    await client.messages.create(
      { model, max_tokens: 8, messages: [{ role: 'user', content: 'Hello' }] },
      {
        headers: {
          'anthropic-version': '2023-06-01',
          'anthropic-beta': 'test-beta',
        },
      },
    );
    const request = new Request(fetch.mock.calls[0][0]);
    expect(request.url).toBe('https://gateway.test/custom/api/messages');
    expect(request.headers.get('anthropic-beta')).toBe('test-beta');
    expect(request.headers.get('anthropic-version')).toBe('2023-06-01');
    await client.messages.create({
      model,
      max_tokens: 8,
      messages: [{ role: 'user', content: 'Hello' }],
    });
    const defaults = new Request(fetch.mock.calls[1][0]);
    expect(defaults.headers.get('anthropic-version')).toBe('2026-10-21');
  });

  test('does not verify a cancelled Messages stream', async () => {
    const fixture = messagesGateway({ streaming: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const response = await client.fetch(
      `${baseUrl}messages`,
      chatRequest({ stream: true }),
    );
    if (response.body === null) throw new Error('missing stream');
    const reader = response.body.getReader();
    await reader.read();
    await reader.cancel();
    await expect(client.verifyResponse('msg_fixture')).rejects.toBeDefined();
    expect(fixture.signatureCalls()).toBe(0);
  });
});
