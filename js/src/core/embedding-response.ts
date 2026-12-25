import * as v from 'valibot';
import { ApiError } from '../utils/errors';

const vector = v.custom<number[]>(
  (value) =>
    Array.isArray(value) && value.length > 0 && value.every(Number.isFinite),
);
const item = v.object({
  embedding: v.union([
    vector,
    v.pipe(
      v.string(),
      v.check((text) => !!text.trim()),
    ),
  ]),
});

const response = v.object({
  data: v.pipe(v.array(item), v.nonEmpty()),
});

export function invalidEmbeddingResponse(): ApiError {
  return new ApiError({
    code: 'api.invalid_response',
    details: {
      path: 'embeddings',
      expected: 'a non-empty list of embeddings with an optional non-empty ID',
      actual: 'missing or invalid',
    },
  });
}

export function embeddingReceiptId(
  value: unknown,
  headerId?: string | null,
): string | undefined {
  if (!v.is(response, value)) throw invalidEmbeddingResponse();
  const id = headerId ?? ('id' in value ? value.id : undefined);
  if (id === undefined) return;
  if (typeof id !== 'string' || !id.trim()) throw invalidEmbeddingResponse();
  return id;
}
