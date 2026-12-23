import type * as anthropic from '@anthropic-ai/sdk';
import type * as openai from 'openai';
import { createAnthropicMessages } from '../cloud-api/inference/anthropic';
import { createOpenAiResources } from '../cloud-api/inference/openai';
import { systemOne as createDecision } from '../cloud-api/inference/typesafe';
import { claimReceipt } from '../receipts/receipt';
import { Sessions } from '../session/preflight';
import type { GatewayTransport } from '../session/transport';
import type {
  EmbeddingCreateParams,
  GatewaySettings,
} from '../types/inference-client';
import type {
  ChatInput,
  CreateChatCompletion,
  CreateEmbedding,
  CreateMessage,
  CreateResponse,
  DeploymentOptions,
  InferenceOptions,
  MessagesInput,
  PreflightOptions,
  ResponseInput,
  SystemOne,
  VerifyDeployment,
} from '../types/standalone';
import { Inference } from './execute';
import { resolveOptions } from './options';

type CreateGatewayTransport<G> = (options?: G) => GatewayTransport;

function prepare<G extends GatewaySettings>(
  createGatewayTransport: CreateGatewayTransport<G>,
  options: DeploymentOptions<G>,
) {
  const config = resolveOptions(options);
  return {
    config,
    sessions: new Sessions(
      config,
      createGatewayTransport(options.gatewayVerification),
    ),
  };
}

function providerOptions<G extends GatewaySettings>(
  createGatewayTransport: CreateGatewayTransport<G>,
  options: InferenceOptions<G>,
) {
  const { config, sessions } = prepare(createGatewayTransport, options);
  const receipt = options.receipt && claimReceipt(options.receipt);
  return new Inference(config, sessions, receipt).provider;
}

export function bindVerifyDeployment<G extends GatewaySettings>(
  createGatewayTransport: CreateGatewayTransport<G>,
): VerifyDeployment<PreflightOptions<G>> {
  return async function verifyDeployment(model, options = {}) {
    return prepare(createGatewayTransport, options).sessions.verifyDeployment(
      model,
      options.forceRefresh,
    );
  };
}

export function bindCreateChatCompletion<G extends GatewaySettings>(
  createGatewayTransport: CreateGatewayTransport<G>,
): CreateChatCompletion<InferenceOptions<G>>;
export function bindCreateChatCompletion<G extends GatewaySettings>(
  createGatewayTransport: CreateGatewayTransport<G>,
) {
  return function createChatCompletion(
    body: ChatInput,
    options: InferenceOptions<G> = {},
    requestOptions?: openai.OpenAI.RequestOptions,
  ) {
    const provider = providerOptions(createGatewayTransport, options);
    return createOpenAiResources(provider).chat.completions.create(
      body,
      requestOptions,
    );
  };
}

export function bindCreateEmbedding<G extends GatewaySettings>(
  createGatewayTransport: CreateGatewayTransport<G>,
): CreateEmbedding<InferenceOptions<G>>;
export function bindCreateEmbedding<G extends GatewaySettings>(
  createGatewayTransport: CreateGatewayTransport<G>,
) {
  return function createEmbedding(
    body: EmbeddingCreateParams,
    options: InferenceOptions<G> = {},
    requestOptions?: openai.OpenAI.RequestOptions,
  ) {
    const provider = providerOptions(createGatewayTransport, options);
    return createOpenAiResources(provider).embeddings.create(
      body,
      requestOptions,
    );
  };
}

export function bindCreateResponse<G extends GatewaySettings>(
  createGatewayTransport: CreateGatewayTransport<G>,
): CreateResponse<InferenceOptions<G>>;
export function bindCreateResponse<G extends GatewaySettings>(
  createGatewayTransport: CreateGatewayTransport<G>,
) {
  return function createResponse(
    body: ResponseInput,
    options: InferenceOptions<G> = {},
    requestOptions?: openai.OpenAI.RequestOptions,
  ) {
    const provider = providerOptions(createGatewayTransport, options);
    return createOpenAiResources(provider).responses.create(
      body,
      requestOptions,
    );
  };
}

export function bindCreateMessage<G extends GatewaySettings>(
  createGatewayTransport: CreateGatewayTransport<G>,
): CreateMessage<InferenceOptions<G>>;
export function bindCreateMessage<G extends GatewaySettings>(
  createGatewayTransport: CreateGatewayTransport<G>,
) {
  return function createMessage(
    body: MessagesInput,
    options: InferenceOptions<G> = {},
    requestOptions?: anthropic.Anthropic.RequestOptions,
  ) {
    const provider = providerOptions(createGatewayTransport, options);
    return createAnthropicMessages(provider).create(body, requestOptions);
  };
}

export function bindSystemOne<G extends GatewaySettings>(
  createGatewayTransport: CreateGatewayTransport<G>,
): SystemOne<InferenceOptions<G>> {
  return function systemOne(body, options = {}, requestOptions) {
    const provider = providerOptions(createGatewayTransport, options);
    return createDecision(provider, body, requestOptions);
  };
}
