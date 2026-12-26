import * as v from 'valibot';
import { captureJson, type Reply } from '../response/capture';
import { invalidCompletionId, parseCompletionId } from '../response/events';
import { isJsonContentType } from '../transport/headers';
import { isPqAlgorithm } from '../utils/algorithms';
import { ApiError } from '../utils/errors';
import type { InferenceConfig } from './options';
import type { JsonResponsePlan } from './plan';

const nonBlank = v.pipe(
  v.string(),
  v.check((text) => !!text.trim()),
);
const embedding = v.object({
  embedding: v.union([
    nonBlank,
    v.pipe(v.array(v.pipe(v.number(), v.finite())), v.nonEmpty()),
  ]),
});
const image = v.union([
  v.object({ url: nonBlank }),
  v.object({ b64_json: nonBlank }),
]);
const payloads = {
  embeddings: v.object({ data: v.pipe(v.array(embedding), v.nonEmpty()) }),
  images: v.object({ data: v.pipe(v.array(image), v.nonEmpty()) }),
};

// A plaintext ML-DSA signature belongs to the Gateway, even if the body has its own ID.
export function jsonReceiptId(
  value: unknown,
  headers: Headers,
  config: InferenceConfig,
) {
  const id =
    isPqAlgorithm(config.signingAlgo) && !config.encryption
      ? headers.get('inference-id')?.trim()
      : parseCompletionId(value);
  if (!id?.trim()) throw invalidCompletionId();
  return id;
}

export async function receiveJson(
  { payload }: JsonResponsePlan,
  reply: Reply,
  config: InferenceConfig,
) {
  const { response } = reply;
  if (!response.ok) return response;
  function invalidResult() {
    return new ApiError({
      code: 'api.invalid_response',
      details: {
        path: payload,
        expected: 'a non-empty list of valid results',
        actual: 'missing or invalid',
      },
    });
  }
  if (
    !response.body ||
    !isJsonContentType(response.headers.get('content-type'))
  ) {
    void response.body?.cancel().catch(() => undefined);
    throw invalidResult();
  }
  return captureJson(reply, (value) => {
    if (!v.is(payloads[payload], value)) throw invalidResult();
    return jsonReceiptId(value, response.headers, config);
  });
}
