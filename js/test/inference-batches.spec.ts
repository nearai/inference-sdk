import batches from '../../test-fixtures/inference-batches.json';
import {
  createEmbedding,
  createResponseReceipt,
  generateImage,
  getSdkError,
  type SigningAlgo,
} from '../src/browser';
import { baseUrl, model } from './inference-client-fixtures';

test.each(batches)(
  '$path: $name',
  async ({ path, algorithm, header, body, expected }) => {
    const receipt = createResponseReceipt();
    const fetch = jest.fn(async (input: RequestInfo | URL) => {
      expect(new URL(new Request(input).url).pathname).toBe(`/v1/${path}`);
      return Response.json(body, {
        headers: header ? { 'Inference-Id': header } : {},
      });
    });
    const options = {
      baseUrl,
      fetch,
      signingAlgo: algorithm as SigningAlgo,
      receipt,
    };
    const call =
      path === 'embeddings'
        ? createEmbedding(
            { model, input: 'hello', encoding_format: 'float' },
            options,
          )
        : generateImage({ model, prompt: 'a sailboat' }, options);
    if (expected) {
      expect((await call).id).toBe(expected);
      expect(receipt.id).toBe(expected);
    } else {
      await expect(call.catch(getSdkError)).resolves.toMatchObject({
        failure: { code: 'api.invalid_response' },
      });
      expect(() => receipt.id).toThrow(
        expect.objectContaining({
          failure: { code: 'api.completion_not_found' },
        }),
      );
    }
    expect(fetch).toHaveBeenCalledTimes(1);
  },
);
