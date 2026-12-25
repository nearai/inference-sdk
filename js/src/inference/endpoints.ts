import { isPqAlgorithm } from '../algorithms';
import type { SignerPolicy } from '../receipts/verify';
import type { E2eeV4EndpointPath } from '../types/e2ee';
import { invalidInput } from '../utils/errors';
import { parseEmbeddings, parseJsonResult } from './embeddings';
import type { Operation, RequestConfig, RequestContext } from './protocol';
import { parseChat, parseMessages, parseResponses } from './request';
import { parseSystemOne } from './systemone';

export type Endpoint = {
  path: string;
  classicalOnly?: boolean;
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
    classicalOnly: true,
    pinModelKey: true,
    signerPolicy: 'gatewayOrModel',
    parse: parseSystemOne,
  },
];

// PQ also accepts these POST routes through the raw HTTP entry point.
const pqRoutes: Endpoint[] = [
  {
    path: 'completions',
    pinModelKey: false,
    signerPolicy: 'gatewayOnly',
    parse: parseChat,
  },
  ...(['rerank', 'score', 'images/generations'] as const).map(
    (path): Endpoint => ({
      path,
      encryptedPath: `/v1/${path}`,
      pinModelKey: true,
      signerPolicy: 'gatewayOrModel',
      parse: parseJsonResult,
    }),
  ),
];

export function createRouter({
  cloud: { baseUrl },
  signingAlgo,
  e2ee,
}: RequestConfig) {
  const pq = isPqAlgorithm(signingAlgo);
  const supported = pq
    ? [...endpoints.filter((endpoint) => !endpoint.classicalOnly), ...pqRoutes]
    : endpoints;
  const { origin } = new URL(baseUrl);
  const routes = new Map(
    supported.map((endpoint) => [
      new URL(endpoint.path, baseUrl).pathname,
      endpoint,
    ]),
  );
  return (request: Request): Endpoint => {
    const url = new URL(request.url);
    const endpoint = routes.get(url.pathname);
    if (
      request.method === 'POST' &&
      url.origin === origin &&
      endpoint &&
      !(pq && url.search)
    ) {
      if (pq && !e2ee)
        return { ...endpoint, signerPolicy: 'gatewayOnly', pinModelKey: false };
      return endpoint;
    }
    throw invalidInput({
      field: 'request',
      reason: 'unsupported_value',
      expected: 'a POST to a supported inference creation endpoint',
      actual: `${request.method} ${url.pathname}`,
    });
  };
}
