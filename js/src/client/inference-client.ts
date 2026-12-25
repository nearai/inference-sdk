import { createRequest } from '../cloud-api/connection';
import {
  type InferenceSystemOne,
  sendLegacySystemOne,
} from '../compat/systemone';
import type { GatewayTransport } from '../deployment/gateway';
import { providerRequest, sendInference } from '../inference/execute';
import { createAnthropicResources } from '../providers/anthropic';
import { createOpenAiResources } from '../providers/openai';
import type { ProviderOptions } from '../providers/provider';
import { createTypeSafeResources } from '../providers/typesafe';
import { retryCount } from '../transport/retry';
import type { SigningAlgo } from '../types/attestation-common';
import type { InferenceConfigInput } from '../types/client';
import type { FetchedGatewayAttestation } from '../types/cloud-api';
import type {
  AttestationVerificationResult,
  VerifyOptions,
} from '../types/deployment';
import type {
  InferenceChat,
  InferenceEmbeddings,
  InferenceMessages,
  InferenceResponses,
  SystemOneMethod,
} from '../types/inference';
import type { VerifiedCompletionResult } from '../types/response';
import { Deployments } from './deployments';
import { type ClientConfig, resolveClientOptions } from './options';
import { Receipts } from './receipts';
import { clientTarget } from './target';

export type InferenceClientBaseOptions = InferenceConfigInput;
type InferenceRequestInit = RequestInit & { maxRetries?: number };

export abstract class InferenceClientBase {
  #config: ClientConfig;
  #transport: GatewayTransport;
  #deployments: Deployments;
  #receipts: Receipts;
  protected readonly signingAlgo: SigningAlgo;
  readonly chat: InferenceChat;
  readonly embeddings: InferenceEmbeddings;
  readonly responses: InferenceResponses;
  readonly messages: InferenceMessages;
  readonly systemOne: SystemOneMethod;

  protected constructor(
    options: InferenceClientBaseOptions,
    transport: GatewayTransport,
  ) {
    this.#transport = transport;
    const config = resolveClientOptions(options);
    this.#config = config;
    this.signingAlgo = config.signingAlgo;
    this.#deployments = new Deployments(config, {
      report: () => this.fetchGatewayAttestation(),
      connect: (fingerprint) => this.createGatewayFetch(fingerprint),
    });
    this.#receipts = new Receipts(config.receiptTtl);
    const provider: ProviderOptions = {
      cloud: config.cloud,
      startRequest: () => providerRequest(config, this.#target()),
    };
    const openai = createOpenAiResources(provider);
    const anthropic = createAnthropicResources(provider);
    const typesafe = createTypeSafeResources(provider);

    this.chat = openai.chat;
    this.embeddings = openai.embeddings;
    this.responses = openai.responses;
    this.messages = anthropic.messages;
    this.systemOne = typesafe.systemOne;
  }

  #target() {
    return clientTarget(
      this.#deployments,
      this.#config.receiptTtl ? this.#receipts.recorder() : undefined,
    );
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

  verifyDeployment(
    model: string,
    options: VerifyOptions = {},
  ): Promise<AttestationVerificationResult> {
    return this.#deployments.verify(model, options.forceRefresh);
  }

  readonly fetch = async (
    input: RequestInfo | URL,
    init?: InferenceRequestInit,
  ): Promise<Response> => {
    const maxRetries = retryCount(
      init?.maxRetries ?? this.#config.cloud.maxRetries,
    );
    return sendInference(this.#config, createRequest(input, init), {
      source: 'fetch',
      maxRetries,
      select: this.#target(),
    });
  };

  verifyResponse(id: string): Promise<VerifiedCompletionResult> {
    return this.#receipts.verify(id);
  }

  clearResponseCache(): void {
    this.#receipts.clear();
  }

  /** @deprecated Use systemOne() instead. */
  readonly systemone: InferenceSystemOne = {
    create: (request, options) =>
      sendLegacySystemOne(
        this.#config,
        this.#deployments,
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
