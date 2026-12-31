import * as v from 'valibot';
import { ApiError } from '../utils/errors';

const item = v.pipe(
  v.object({ url: v.nullish(v.string()), b64_json: v.nullish(v.string()) }),
  v.check(({ url, b64_json }) => !!(url?.trim() || b64_json?.trim())),
);

const response = v.object({
  data: v.pipe(v.array(item), v.nonEmpty()),
});

export function invalidImageResponse(): ApiError {
  return new ApiError({
    code: 'api.invalid_response',
    details: {
      path: 'images/generations',
      expected: 'a non-empty list of images with an optional non-empty ID',
      actual: 'missing or invalid',
    },
  });
}

export function imageReceiptId(
  value: unknown,
  headerId?: string | null,
): string | undefined {
  if (!v.is(response, value)) throw invalidImageResponse();
  const id = headerId ?? ('id' in value ? value.id : undefined);
  if (id === undefined) return;
  if (typeof id !== 'string' || !id.trim()) throw invalidImageResponse();
  return id;
}
