import { ApiError } from '../utils/errors';

/** Enforce the limit while reading, including chunked bodies with no Content-Length. */
export function limitResponseBody(
  response: Response,
  limit?: number,
): Response {
  if (!limit || !response.body) return response;
  let size = 0;
  const limited = response.body.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        size += chunk.byteLength;
        if (size > limit)
          throw new ApiError({
            code: 'api.invalid_response',
            details: {
              path: 'body',
              expected: 'bounded response',
              actual: 'response too large',
            },
          });
        controller.enqueue(chunk);
      },
    }),
  );
  return new Response(limited, response);
}
