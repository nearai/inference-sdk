import type { E2eeModelKey, PreparedE2eeChatRequest } from '../types/e2ee';
import type { InferenceConfig } from './options';

export type RequestConfig = Pick<InferenceConfig, 'cloud' | 'e2ee' | 'ohttp'>;

export type RequestContext = {
  request: Request;
  config: RequestConfig;
  source: 'provider' | 'fetch';
  headers: Headers;
};

export type Reply = {
  response: Response;
  signal: AbortSignal;
  decryptResponse?: PreparedE2eeChatRequest['decryptResponse'];
  register?: (id: string, body: Promise<Uint8Array>) => void;
};

// Parse once per call. Prepare a fresh wire request for each attempt.
// Only the final response is passed to the protocol's reader.
export type Operation = {
  model: string;
  resource: 'completion' | 'systemone';
  prepare: (modelKey?: E2eeModelKey) => {
    request: Request;
    requestBody: Uint8Array;
    decryptResponse?: PreparedE2eeChatRequest['decryptResponse'];
  };
  receive: (reply: Reply) => Promise<Response>;
};
