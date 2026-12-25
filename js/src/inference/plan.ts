import type { StreamProtocol } from '../response/events';
import type { SignerPolicy } from '../response/verify';
import type { E2eeV4EndpointPath } from '../types/e2ee';
import { isPqAlgorithm } from '../utils/algorithms';
import { invalidInput } from '../utils/errors';
import type { Encryption, InferenceConfig } from './options';

export type JsonResponsePlan = {
  kind: 'json';
  payload: 'embeddings' | 'images';
  receiptId: 'optional-body' | 'body' | 'inference-id';
};

type ResponsePlan =
  { kind: StreamProtocol } | { kind: 'systemone' } | JsonResponsePlan;

export type InferencePlan = {
  pinModelKey: boolean;
  signerPolicy: SignerPolicy;
  encryption?: Encryption & { path: E2eeV4EndpointPath };
  response: ResponsePlan;
};

type InferenceMode = {
  pq: boolean;
  encryption?: Encryption;
  ohttp: boolean;
};

type Endpoint = {
  path: string;
  requires?: 'classical' | 'pq';
  plan(mode: InferenceMode): InferencePlan;
};

const endpoints: Endpoint[] = [
  { path: 'chat/completions', plan: planChat },
  { path: 'embeddings', plan: planEmbeddings },
  { path: 'responses', plan: planResponses },
  { path: 'messages', plan: planMessages },
  { path: 'systemone', requires: 'classical', plan: planSystemOne },
  { path: 'completions', requires: 'pq', plan: planCompletions },
  { path: 'images/generations', requires: 'pq', plan: planImages },
];

export function planInference(
  request: Request,
  { cloud, signingAlgo, encryption, ohttp }: InferenceConfig,
): InferencePlan {
  const base = new URL(cloud.baseUrl);
  const url = new URL(request.url);
  const pq = isPqAlgorithm(signingAlgo);
  const family = pq ? 'pq' : 'classical';
  if (request.method !== 'POST' || url.origin !== base.origin)
    throw unsupportedEndpoint(request, url);
  if (pq && url.search) throw unsupportedEndpoint(request, url);

  const endpoint = endpoints.find(
    ({ path }) => url.pathname === base.pathname + path,
  );
  if (!endpoint || (endpoint.requires && endpoint.requires !== family))
    throw unsupportedEndpoint(request, url);
  return endpoint.plan({ pq, encryption, ohttp });
}

function unsupportedEndpoint(request: Request, url: URL) {
  return invalidInput({
    field: 'request',
    reason: 'unsupported_value',
    expected: 'a POST to a supported inference creation endpoint',
    actual: `${request.method} ${url.pathname}`,
  });
}

// Plaintext ML-DSA requests are Gateway-signed and never pin a model key.
function modelRequest(
  { pq, encryption }: InferenceMode,
  path: E2eeV4EndpointPath,
  response: ResponsePlan,
): InferencePlan {
  if (pq && !encryption)
    return { pinModelKey: false, signerPolicy: 'gatewayOnly', response };
  return {
    pinModelKey: true,
    signerPolicy: encryption?.keyMode ? 'modelOnly' : 'gatewayOrModel',
    encryption: encryption && { ...encryption, path },
    response,
  };
}

function planChat(mode: InferenceMode): InferencePlan {
  return modelRequest(mode, '/v1/chat/completions', {
    kind: 'chat',
  });
}

function planEmbeddings(mode: InferenceMode): InferencePlan {
  const { pq, encryption } = mode;
  if (!pq && encryption && (encryption.version !== 4 || encryption.keyMode))
    throw invalidInput({
      field: 'e2ee',
      reason: 'unsupported_value',
      expected: 'E2EE v4 with the default model key for embeddings',
    });
  return modelRequest(mode, '/v1/embeddings', {
    kind: 'json',
    payload: 'embeddings',
    receiptId: pq ? pqReceiptId(mode) : 'optional-body',
  });
}

function planImages(mode: InferenceMode): InferencePlan {
  return modelRequest(mode, '/v1/images/generations', {
    kind: 'json',
    payload: 'images',
    receiptId: pqReceiptId(mode),
  });
}

function pqReceiptId({ encryption }: InferenceMode) {
  return encryption ? 'body' : 'inference-id';
}

function gatewayRequest(
  mode: InferenceMode,
  protocol: StreamProtocol,
  modelKey: 'pinned' | 'unbound',
): InferencePlan {
  if (mode.encryption)
    throw invalidInput({
      field: 'e2ee',
      reason: 'unsupported_value',
      expected: 'an endpoint supporting model E2EE',
    });
  return {
    pinModelKey: modelKey === 'pinned',
    signerPolicy: 'gatewayOnly',
    response: { kind: protocol },
  };
}

function planResponses(mode: InferenceMode): InferencePlan {
  return gatewayRequest(mode, 'responses', mode.pq ? 'unbound' : 'pinned');
}

function planMessages(mode: InferenceMode): InferencePlan {
  return gatewayRequest(mode, 'messages', 'unbound');
}

function planCompletions(mode: InferenceMode): InferencePlan {
  return gatewayRequest(mode, 'chat', 'unbound');
}

function planSystemOne({ encryption, ohttp }: InferenceMode): InferencePlan {
  if (ohttp || encryption)
    throw invalidInput({
      field: 'systemone',
      reason: 'unsupported_value',
      expected: 'System One requires e2ee: false and ohttp: false',
    });
  return {
    pinModelKey: true,
    signerPolicy: 'gatewayOrModel',
    response: { kind: 'systemone' },
  };
}
