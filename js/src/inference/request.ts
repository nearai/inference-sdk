import { isPqAlgorithm } from '../algorithms';
import { NO_ALIASING_HEADER } from '../cloud-api/connection';
import { captureCompletion } from '../receipts/capture';
import { removeE2eeHeaders } from '../transport/headers';
import { invalidInput, VerificationError } from '../utils/errors';
import { decodeInferenceRequest, prepareDecodedRequest } from './e2ee-request';
import type { Operation, Reply, RequestContext } from './protocol';

type JsonProtocol = {
  validate?: (body: Record<string, unknown>) => void;
  headers?: (headers: Headers, defaults: Headers) => void;
  receive: (reply: Reply, stream?: boolean) => Promise<Response>;
};

export function parseChat(context: RequestContext) {
  return parseJsonRequest(context, {
    receive: (reply, stream) => captureCompletion('chat', reply, stream),
  });
}

export function parseResponses(context: RequestContext) {
  return parseJsonRequest(context, {
    receive: (reply, stream) => captureCompletion('responses', reply, stream),
  });
}

export function parseMessages(context: RequestContext) {
  return parseJsonRequest(context, {
    headers(headers, defaults) {
      // Ignore any unrelated key inserted by the Anthropic wrapper.
      const key = defaults.get('x-api-key');
      if (key === null) headers.delete('x-api-key');
      else headers.set('x-api-key', key);
      if (!headers.has('anthropic-version'))
        headers.set('anthropic-version', '2023-06-01');
    },
    receive: (reply, stream) => captureCompletion('messages', reply, stream),
  });
}

export async function parseJsonRequest(
  { request, config, headers, encryptedPath, source }: RequestContext,
  protocol: JsonProtocol,
): Promise<Operation> {
  if (config.e2ee && !encryptedPath) {
    throw invalidInput({
      field: 'e2ee',
      reason: 'unsupported_value',
      expected: 'an endpoint supporting model E2EE',
    });
  }
  const decoded = await decodeInferenceRequest({ request });
  protocol.validate?.(decoded.body);
  // Raw HTTP accepts either format. The v4 decryptor enforces its own framing.
  const stream =
    source === 'provider' && config.e2ee?.version !== 4
      ? decoded.body.stream === true
      : undefined;
  return {
    model: decoded.body.model,
    resource: 'completion',
    prepare(modelKey) {
      if (config.e2ee && encryptedPath) {
        if (!modelKey)
          throw new VerificationError({
            code: 'policy.model_attestation_required',
          });
        return prepareDecodedRequest(
          {
            request,
            headers,
            modelKey,
            ...config.e2ee,
          },
          decoded,
          encryptedPath,
        );
      }
      const plain = new Headers(headers);
      plain.set(NO_ALIASING_HEADER, 'true');
      removeE2eeHeaders(plain);
      protocol.headers?.(plain, config.cloud.request.defaultHeaders);
      if (isPqAlgorithm(config.signingAlgo))
        plain.set('x-signing-algo', config.signingAlgo);
      if (modelKey) plain.set('x-model-pub-key', modelKey.publicKey);
      return {
        request: new Request(request, {
          headers: plain,
          body: decoded.wireBytes,
        }),
        requestBody: decoded.wireBytes,
      };
    },
    receive: (reply) => protocol.receive(reply, stream),
  };
}
