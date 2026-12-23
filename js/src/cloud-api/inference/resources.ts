import * as anthropic from '@anthropic-ai/sdk';
import * as openai from 'openai';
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

type Resource = {
  create(body: never, options: RequestOptions): ProviderCall;
};

// Keep the provider's create overloads and leave its other methods private.
export function createOnly<C extends ProviderClient, T extends Resource>(
  clientFor: (send: ProviderSend) => C,
  select: (client: C) => T,
  provider: ProviderOptions,
  path: string,
): Pick<T, 'create'> {
  return {
    create(body: never, options?: RequestOptions) {
      const count = retryCount(
        options?.maxRetries ?? provider.cloud.maxRetries,
      );
      // The resource decides how to parse the response from the request body.
      const single = { ...options, maxRetries: 0 };
      delete single.stream;
      const operation = createProviderRequest(provider, count);
      const client = clientFor(operation.send);
      const resource = select(client);
      if (!count) return resource.create(body, single);
      return createWithRetries(client, resource, operation, {
        path,
        body,
        options: single,
      });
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
  client: ProviderClient,
  resource: Resource,
  operation: ReturnType<typeof createProviderRequest>,
  request: { path: string; body: never; options: RequestOptions },
) {
  const { path, body, options } = request;
  const controller = new AbortController();
  const signal = requestSignal(controller, options);
  const startTime = Date.now();
  const result = operation
    .run(signal, () => resource.create(body, { ...options, signal }))
    .catch((error: unknown) => {
      if (!signal.aborted) throw error;
      throw client instanceof anthropic.Anthropic
        ? new anthropic.APIUserAbortError()
        : new openai.APIUserAbortError();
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
  return client instanceof anthropic.Anthropic
    ? new anthropic.APIPromise(client, props, parse)
    : new openai.APIPromise(client, props, parse);
}
