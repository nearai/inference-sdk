import type { SignerPolicy } from '../receipts/verify';
import { invalidInput } from '../utils/errors';
import { parseEmbeddings } from './embeddings';
import type { Operation, RequestContext } from './protocol';
import { parseChat, parseMessages, parseResponses } from './request';
import { parseSystemOne } from './systemone';

type Endpoint = {
  path: string;
  signerPolicy: SignerPolicy;
  parse: (context: RequestContext) => Promise<Operation>;
};

const endpoints: Endpoint[] = [
  {
    path: 'chat/completions',
    signerPolicy: 'gatewayOrModel',
    parse: parseChat,
  },
  {
    path: 'responses',
    signerPolicy: 'gatewayOnly',
    parse: parseResponses,
  },
  {
    path: 'messages',
    signerPolicy: 'gatewayOnly',
    parse: parseMessages,
  },
  {
    path: 'systemone',
    signerPolicy: 'gatewayOrModel',
    parse: parseSystemOne,
  },
  {
    path: 'embeddings',
    signerPolicy: 'gatewayOrModel',
    parse: parseEmbeddings,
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
