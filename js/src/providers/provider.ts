import type { CloudApiConnection } from '../cloud-api/connection';

export const PLACEHOLDER_API_KEY = 'not-needed';

export type ProviderOptions = {
  cloud: Pick<CloudApiConnection, 'baseUrl' | 'request' | 'maxRetries'>;
  jsonReceiptId: (value: unknown, headers: Headers) => string;
  startRequest: () => (request: Request) => Promise<Response>;
};

type Resource = { create(body: unknown, options?: unknown): unknown };

// Expose only create, preserving the SDK's overloads and one transport per call.
export function createOnly<T extends Resource>(
  resource: () => T,
): Pick<T, 'create'> {
  return {
    create(body, options) {
      return resource().create(body, options);
    },
  };
}
