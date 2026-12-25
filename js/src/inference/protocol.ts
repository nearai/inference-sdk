import type { PendingReceipt } from '../receipts/capture';
import type { E2eeV4EndpointPath, PreparedE2eeRequest } from '../types/e2ee';
import type { Awaitable } from '../types/shared';
import type { ModelResponseContext } from '../types/verification';
import type { ModelKey } from './model-key';
import type { InferenceConfig } from './options';

export type RequestConfig = Pick<
  InferenceConfig,
  'cloud' | 'e2ee' | 'ohttp'
> & { signingAlgo?: InferenceConfig['signingAlgo'] };

export type RequestContext = {
  request: Request;
  config: RequestConfig;
  source: 'provider' | 'fetch';
  headers: Headers;
  encryptedPath?: E2eeV4EndpointPath;
};

export type Reply = {
  response: Response;
  signal: AbortSignal;
  decryptResponse?: PreparedE2eeRequest['decryptResponse'];
  receipt?: PendingReceipt;
};

// Parse once per call. Prepare a fresh wire request for each attempt.
// Only the final response is passed to the protocol's reader.
export type PreparedRequest = {
  request: Request;
  requestBody: Uint8Array;
  context?: ModelResponseContext;
  decryptResponse?: PreparedE2eeRequest['decryptResponse'];
};

export type Operation = {
  model: string;
  resource: 'completion' | 'systemone';
  prepare: (modelKey?: ModelKey) => Awaitable<PreparedRequest>;
  receive: (reply: Reply) => Promise<Response>;
};
