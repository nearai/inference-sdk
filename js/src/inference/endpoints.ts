import type { SignerPolicy } from '../receipts/verify';
import type { E2eeV4EndpointPath } from '../types/e2ee';
import { invalidInput } from '../utils/errors';
import { parseEmbeddings } from './embeddings';
import type { Operation, RequestContext } from './protocol';
import { parseChat, parseMessages, parseResponses } from './request';
import { parseSystemOne } from './systemone';

export type Endpoint = {
  path: string;
  pinModelKey: boolean;
  encryptedPath?: E2eeV4EndpointPath;
  signerPolicy: SignerPolicy;
  parse: (context: RequestContext) => Promise<Operation>;
};

const endpoints: Endpoint[] = [
  {
    path: 'chat/completions',
    pinModelKey: true,
    encryptedPath: '/v1/chat/completions',
    signerPolicy: 'gatewayOrModel',
    parse: parseChat,
  },
  {
    path: 'embeddings',
    pinModelKey: true,
    encryptedPath: '/v1/embeddings',
    signerPolicy: 'gatewayOrModel',
    parse: parseEmbeddings,
  },
  {
    path: 'responses',
    pinModelKey: true,
    signerPolicy: 'gatewayOnly',
    parse: parseResponses,
  },
  {
    path: 'messages',
    pinModelKey: false,
    signerPolicy: 'gatewayOnly',
    parse: parseMessages,
  },
  {
    path: 'systemone',
    pinModelKey: true,
    signerPolicy: 'gatewayOrModel',
    parse: parseSystemOne,
  },
];

export function createRouter(baseUrl: string) {
  const { origin } = new URL(baseUrl);
  const routes = new Map(
    endpoints.map((endpoint) => [
      new URL(endpoint.path, baseUrl).pathname,
      endpoint,
    ]),
  );
  return (request: Request): Endpoint => {
    const url = new URL(request.url);
    const endpoint = routes.get(url.pathname);
    if (request.method === 'POST' && url.origin === origin && endpoint)
      return endpoint;
    throw invalidInput({
      field: 'request',
      reason: 'unsupported_value',
      expected: 'a POST to a supported inference creation endpoint',
      actual: `${request.method} ${url.pathname}`,
    });
  };
}
