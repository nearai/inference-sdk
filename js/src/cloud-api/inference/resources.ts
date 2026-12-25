import type * as anthropic from '@anthropic-ai/sdk';
import type * as openai from 'openai';
import { retryCount } from '../../transport/retry';
import {
  createProviderRequest,
  type ProviderOptions,
  type ProviderSend,
} from './provider';

type ProviderClient = openai.OpenAI | anthropic.Anthropic;
type ProviderCall = openai.APIPromise<unknown> | anthropic.APIPromise<unknown>;
type RequestOptions = Pick<
  openai.OpenAI.RequestOptions | anthropic.Anthropic.RequestOptions,
  'maxRetries' | 'signal' | 'fetchOptions' | 'stream'
>;

type ProviderResource = {
  create(body: never, options: RequestOptions): ProviderCall;
};

type ResourceSelector<Client, Resource> = (client: Client) => Resource;
type AbortErrorFactory = () => Error;
type ResourceRequest = {
  path: string;
  body: never;
  options: RequestOptions;
};

export type ProviderAdapter<Client extends ProviderClient> = {
  clientFor: (send: ProviderSend) => Client;
  abortError: AbortErrorFactory;
  wrap: (
    client: Client,
    retry: ReturnType<typeof createWithRetries>,
  ) => ProviderCall;
};

// Keep the provider's create overloads and leave its other methods private.
export function createOnly<
  Client extends ProviderClient,
  Resource extends ProviderResource,
>(
  adapter: ProviderAdapter<Client>,
  select: ResourceSelector<Client, Resource>,
  provider: ProviderOptions,
  path: string,
): Pick<Resource, 'create'> {
  return {
    create(body: never, options?: RequestOptions) {
      const count = retryCount(
        options?.maxRetries ?? provider.cloud.maxRetries,
      );
      // The resource decides how to parse the response from the request body.
      const single = { ...options, maxRetries: 0 };
      delete single.stream;
      const operation = createProviderRequest(provider, count);
      const client = adapter.clientFor(operation.send);
      const resource = select(client);
      if (!count) return resource.create(body, single);
      const retry = createWithRetries(adapter.abortError, resource, operation, {
        path,
        body,
        options: single,
      });
      return adapter.wrap(client, retry);
    },
  };
}

function requestSignal(controller: AbortController, options: RequestOptions) {
  const signals = [controller.signal];
  if (options.signal) signals.push(options.signal);
  const fetchSignal = options.fetchOptions?.signal;
  if (fetchSignal) signals.push(fetchSignal);
  return AbortSignal.any(signals);
}

function createWithRetries(
  abortError: AbortErrorFactory,
  resource: ProviderResource,
  operation: ReturnType<typeof createProviderRequest>,
  request: ResourceRequest,
) {
  const { path, body, options } = request;
  const controller = new AbortController();
  const signal = requestSignal(controller, options);
  const startTime = Date.now();
  const result = operation
    .run(signal, () => resource.create(body, { ...options, signal }))
    .catch((error: unknown) => {
      if (!signal.aborted) throw error;
      throw abortError();
    });

  // Returning the successful call from an async function would parse its body.
  // Expose its headers immediately and defer parsing to that same native call.
  const props = result.then(({ response }) => ({
    response,
    options: { ...options, method: 'post' as const, path, body, signal },
    controller,
    startTime,
    requestLogID: path,
    retryOfRequestLogID: undefined,
  }));
  const parse = () => result.then(({ call }) => call);
  return { props, parse };
}
