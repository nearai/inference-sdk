import type * as typesafe from '@typesafe-ai/sdk';
import { sendLegacySystemOne } from './compat/systemone';
import { createRequest } from './cloud-api/connection';
import { Inference } from './inference/client';
import {
  type InferenceConfig,
  resolveClientOptions,
} from './inference/options';
import { createAnthropicMessages } from './cloud-api/inference/anthropic';
import { createOpenAiResources } from './cloud-api/inference/openai';
import { systemOne } from './cloud-api/inference/typesafe';
import { Receipts } from './receipts/records';
import { Sessions } from './session/deployment';
import type { GatewayTransport } from './session/transport';
import { retryCount } from './transport/retry';
import type { SigningAlgo } from './types/attestation-common';
import type { FetchedGatewayAttestation } from './types/cloud-api';
import type {
  AttestationVerificationResult,
  InferenceChat,
  InferenceConfigInput,
  InferenceEmbeddings,
  InferenceMessages,
  InferenceResponses,
  VerifiedCompletionResult,
  VerifyOptions,
} from './types/inference-client';
import type { SystemOneDecision, SystemOneParams } from './types/systemone';

export type InferenceClientBaseOptions = InferenceConfigInput;

type InferenceRequestInit = RequestInit & { maxRetries?: number };

/** Verified Gateway inference shared by the browser and Node transports. */
export abstract class InferenceClientBase {
  #transport: GatewayTransport;
  #config: InferenceConfig;
  #inference: Inference;
  #sessions: Sessions;
  #receipts: Receipts;
  protected readonly signingAlgo: SigningAlgo;

  readonly chat: InferenceChat;
  readonly embeddings: InferenceEmbeddings;
  readonly responses: InferenceResponses;
  readonly messages: InferenceMessages;

  protected constructor(
    options: InferenceClientBaseOptions,
    transport: GatewayTransport,
  ) {
    this.#transport = transport;
    const config = resolveClientOptions(options);
    this.#config = config;
    this.signingAlgo = config.signingAlgo;
    this.#sessions = new Sessions(config, {
      report: () => this.fetchGatewayAttestation(),
      connect: (fingerprint) => this.createGatewayFetch(fingerprint),
    });
    this.#receipts = new Receipts(config.receiptTtl);
    this.#inference = new Inference(
      config,
      this.#sessions,
      config.receiptTtl ? this.#receipts : undefined,
    );
    const { chat, embeddings, responses } = createOpenAiResources(
      this.#inference.provider,
    );
    this.chat = chat;
    this.embeddings = embeddings;
    this.responses = responses;
    this.messages = createAnthropicMessages(this.#inference.provider);
  }

  protected fetchGatewayAttestation(): Promise<FetchedGatewayAttestation> {
    return this.#transport.report(this.#config.cloud, this.signingAlgo);
  }

  protected createGatewayFetch(
    peerSpkiFingerprint?: string,
  ): typeof globalThis.fetch {
    return this.#transport.connect(peerSpkiFingerprint);
  }

  getBaseUrl(): string {
    return this.#config.cloud.baseUrl;
  }

  /** Verify the required deployments without sending a prompt. */
  async verifyDeployment(
    model: string,
    { forceRefresh = false }: VerifyOptions = {},
  ): Promise<AttestationVerificationResult> {
    return this.#sessions.verifyDeployment(model, forceRefresh);
  }

  /** Send one verified request to a configured inference endpoint. */
  readonly fetch = async (
    input: RequestInfo | URL,
    init?: InferenceRequestInit,
  ): Promise<Response> => {
    const retries = retryCount(
      init?.maxRetries ?? this.#config.cloud.maxRetries,
    );
    return this.#inference.send(createRequest(input, init), {
      source: 'fetch',
      maxRetries: retries,
    });
  };

  /** Send a TypeSafe decision request and verify its decisionId with verifyResponse(). */
  systemOne<const Questions extends typesafe.Questions>(
    request: SystemOneParams<Questions>,
    options?: typesafe.RequestOptions,
  ): typesafe.APIPromise<SystemOneDecision<Questions>> {
    return systemOne(this.#inference.provider, request, options);
  }

  /** Verify a captured response by ID. Consume streaming responses first. */
  verifyResponse(id: string): Promise<VerifiedCompletionResult> {
    return this.#receipts.verify(id);
  }

  clearResponseCache(): void {
    this.#receipts.clear();
  }

  /** @deprecated Use systemOne() instead. */
  readonly systemone: import('./compat/systemone').InferenceSystemOne = {
    create: (request, options) =>
      sendLegacySystemOne(
        this.#config,
        this.#inference,
        this.#receipts,
        request,
        options,
      ),
  };

  /** @deprecated Use verifyDeployment instead. */
  verify(
    model: string,
    options?: VerifyOptions,
  ): Promise<AttestationVerificationResult> {
    return this.verifyDeployment(model, options);
  }
}
