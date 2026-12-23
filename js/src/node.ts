import {
  bindCreateChatCompletion,
  bindCreateEmbedding,
  bindCreateMessage,
  bindCreateResponse,
  bindSystemOne,
  bindVerifyDeployment,
} from './inference/standalone';
import {
  createGatewayTransport,
  type GatewayVerificationOptions,
} from './node/gateway';
import type * as standalone from './types/standalone';

export * from './public';

export {
  InferenceClient,
  type InferenceClientOptions,
} from './node/inference-client';
export {
  fetchGatewayAttestation,
  type FetchGatewayAttestationParams,
  type GatewayVerificationOptions,
} from './node/gateway';
export { createPinnedTlsFetch } from './node/https';

// Standalone deployment verification
export type PreflightOptions =
  standalone.PreflightOptions<GatewayVerificationOptions>;
export type VerifyDeployment = standalone.VerifyDeployment<PreflightOptions>;
export const verifyDeployment: VerifyDeployment =
  /* @__PURE__ */ bindVerifyDeployment(createGatewayTransport);

// Standalone inference
export type InferenceOptions =
  standalone.InferenceOptions<GatewayVerificationOptions>;

export type CreateChatCompletion =
  standalone.CreateChatCompletion<InferenceOptions>;
export const createChatCompletion: CreateChatCompletion =
  /* @__PURE__ */ bindCreateChatCompletion(createGatewayTransport);

export type CreateEmbedding = standalone.CreateEmbedding<InferenceOptions>;
export const createEmbedding: CreateEmbedding =
  /* @__PURE__ */ bindCreateEmbedding(createGatewayTransport);

export type CreateResponse = standalone.CreateResponse<InferenceOptions>;
export const createResponse: CreateResponse =
  /* @__PURE__ */ bindCreateResponse(createGatewayTransport);

export type CreateMessage = standalone.CreateMessage<InferenceOptions>;
export const createMessage: CreateMessage = /* @__PURE__ */ bindCreateMessage(
  createGatewayTransport,
);

export type SystemOne = standalone.SystemOne<InferenceOptions>;
export const systemOne: SystemOne = /* @__PURE__ */ bindSystemOne(
  createGatewayTransport,
);

export { AttestationClient } from './compat/node-attestation-client';
