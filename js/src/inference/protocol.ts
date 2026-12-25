import type { ModelKey } from '../encryption/model-key';
import type { Reply } from '../response/capture';
import type { PreparedE2eeRequest } from '../types/e2ee';
import type { Awaitable } from '../types/shared';
import type { ModelResponseContext } from '../types/verification';
import type { InferenceConfig } from './options';
import type { InferencePlan } from './plan';

export type RequestContext = {
  config: InferenceConfig;
  plan: InferencePlan;
  source: 'fetch' | 'provider';
  request: Request;
  headers: Headers;
};

export type PreparedRequest = {
  request: Request;
  requestBody: Uint8Array;
  decryptResponse?: PreparedE2eeRequest['decryptResponse'];
  context?: ModelResponseContext;
};

export type Operation = {
  model: string;
  resource: 'completion' | 'systemone';
  prepare(modelKey?: ModelKey): Awaitable<PreparedRequest>;
  receive(reply: Reply): Promise<Response>;
};
