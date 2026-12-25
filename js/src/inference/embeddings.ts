import * as v from 'valibot';
import { isPqAlgorithm } from '../algorithms';
import { captureJson } from '../receipts/capture';
import { parseCompletionId } from '../receipts/events';
import { isJsonContentType } from '../transport/headers';
import { ApiError, invalidInput } from '../utils/errors';
import type { RequestContext } from './protocol';
import { parseJsonRequest } from './request';

export function parseEmbeddings(context: RequestContext) {
  const { e2ee, signingAlgo } = context.config;
  if (isPqAlgorithm(signingAlgo))
    return parseJsonResult(context, embeddingReceiptId);
  if (e2ee && (e2ee.version !== 4 || e2ee.keyMode !== undefined))
    throw invalidInput({
      field: 'e2ee',
      reason: 'unsupported_value',
      expected: 'E2EE v4 with the default model key for embeddings',
    });
  return parseJsonRequest(context, {
    validate(body) {
      if (body.stream === true)
        throw invalidInput({
          field: 'stream',
          reason: 'unsupported_value',
          expected: 'non-streaming embeddings',
        });
    },
    async receive(reply) {
      const { response } = reply;
      if (!response.ok) return response;
      if (
        !response.body ||
        !isJsonContentType(response.headers.get('content-type'))
      ) {
        void response.body?.cancel().catch(() => undefined);
        throw invalidEmbeddingResponse();
      }
      return captureJson(reply, embeddingReceiptId);
    },
  });
}

const embeddingList = v.object({
  data: v.custom<unknown[]>(
    (items) => Array.isArray(items) && items.length > 0,
  ),
  id: v.optional(v.pipe(v.string(), v.minLength(1))),
});

function embeddingReceiptId(value: unknown) {
  const parsed = v.safeParse(embeddingList, value);
  if (!parsed.success) throw invalidEmbeddingResponse();
  return parsed.output.id;
}

function invalidEmbeddingResponse() {
  return new ApiError({
    code: 'api.invalid_response',
    details: {
      path: 'embeddings',
      expected: 'a non-empty JSON embedding list with an optional non-empty ID',
      actual: 'missing or invalid',
    },
  });
}

// Plaintext ML-DSA signs the Inference-Id header. Encrypted JSON has its own ID.
export function parseJsonResult(
  context: RequestContext,
  validateResult?: (value: unknown) => string | undefined,
) {
  return parseJsonRequest(context, {
    validate(body) {
      if (body.stream === true)
        throw invalidInput({
          field: 'stream',
          reason: 'unsupported_value',
          expected: 'a non-streaming JSON request',
        });
    },
    async receive(reply) {
      const { response, decryptResponse } = reply;
      if (!response.ok) return response;
      const id = response.headers.get('inference-id')?.trim();
      if (
        !response.body ||
        !isJsonContentType(response.headers.get('content-type')) ||
        (!decryptResponse && !id)
      ) {
        void response.body?.cancel().catch(() => undefined);
        throw new ApiError({
          code: 'api.invalid_response',
          details: {
            path: 'inference',
            expected: decryptResponse ? 'JSON' : 'JSON with Inference-Id',
            actual: 'missing or invalid',
          },
        });
      }
      return captureJson(reply, (value) => {
        if (!value || typeof value !== 'object' || Array.isArray(value))
          throw new ApiError({
            code: 'api.invalid_response',
            details: {
              path: 'inference',
              expected: 'a JSON object',
              actual: 'invalid response',
            },
          });
        validateResult?.(value);
        return decryptResponse ? parseCompletionId(value) : id;
      });
    },
  });
}
