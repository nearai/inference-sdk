import { NO_ALIASING_HEADER } from '../cloud-api/connection';
import { captureCompletion } from '../receipts/capture';
import { removeE2eeHeaders } from '../transport/headers';
import { invalidInput, VerificationError } from '../utils/errors';
import { decodeInferenceRequest, prepareDecodedRequest } from './e2ee-request';
import type { Operation, RequestContext } from './protocol';

type JsonProtocol = {
  validate?: (body: Record<string, unknown>) => void;
  headers?: (headers: Headers, defaults: Headers) => void;
  receive: Operation['receive'];
};

export function parseChat(context: RequestContext) {
  return parseJsonRequest(context, {
    receive: (reply) => captureCompletion('chat', reply),
  });
}

export function parseResponses(context: RequestContext) {
  return parseJsonRequest(context, {
    receive: (reply) => captureCompletion('responses', reply),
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
    receive: (reply) => captureCompletion('messages', reply),
  });
}

export async function parseJsonRequest(
  { request, config, headers, encryptedPath }: RequestContext,
  protocol: JsonProtocol,
): Promise<Operation> {
  if (config.e2ee && !encryptedPath) {
    throw invalidInput({
      field: 'e2ee',
      reason: 'unsupported_value',
      expected: 'field-level E2EE disabled for Responses and Messages',
    });
  }
  const decoded = await decodeInferenceRequest({ request });
  protocol.validate?.(decoded.body);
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
      if (modelKey) plain.set('x-model-pub-key', modelKey.publicKey);
      return {
        request: new Request(request, {
          headers: plain,
          body: decoded.wireBytes,
        }),
        requestBody: decoded.wireBytes,
      };
    },
    receive: protocol.receive,
  };
}
