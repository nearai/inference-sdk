import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  ant,
  type InferenceClient,
  openai,
  typesafe,
} from '@nearai/inference-sdk';

// @ts-expect-error System One request types are exported through typesafe.
export type FormerRootRequest = import('@nearai/inference-sdk').SystemOneParams;

test('provider namespaces expose the official package exports', async () => {
  const providers = [
    [openai, await import('openai')],
    [ant, await import('@anthropic-ai/sdk')],
    [typesafe, await import('@typesafe-ai/sdk')],
  ] as const;
  for (const [namespace, upstream] of providers) {
    for (const name of Object.keys(upstream)) {
      assert.ok(Object.hasOwn(namespace, name), name);
    }
  }
});

test('provider parameters fit the public inference methods', () => {
  const fn: openai.shared.FunctionDefinition = { name: 'lookup' };
  const chat: Parameters<InferenceClient['chat']['completions']['create']>[0] =
    {
      model: 'model',
      messages: [],
      tools: [{ type: 'function', function: fn }],
    } satisfies openai.ChatCompletionsCreateParams;
  const tool: openai.responses.FunctionTool = {
    type: 'function',
    name: 'lookup',
    parameters: {},
    strict: false,
  };
  const response: Parameters<InferenceClient['responses']['create']>[0] = {
    model: 'model',
    tools: [tool],
  } satisfies openai.ResponsesCreateParams;
  const anthropicTool: ant.Tool = {
    name: 'lookup',
    input_schema: { type: 'object' },
  };
  const message: Parameters<InferenceClient['messages']['create']>[0] = {
    model: 'model',
    messages: [],
    max_tokens: 1,
    tools: [anthropicTool],
  } satisfies ant.MessagesCreateParams;
  const asset = new typesafe.Image(new Uint8Array([1]));
  const decision: Parameters<InferenceClient['systemOne']>[0] = {
    model: 'model',
    state: '<photo>',
    assets: { '<photo>': asset },
    questions: { visible: typesafe.noul('Is it visible?') },
  } satisfies typesafe.SystemOneParams;
  assert.equal(chat.tools?.length, 1);
  assert.equal(response.tools?.[0], tool);
  assert.equal(message.tools?.[0], anthropicTool);
  assert.equal(decision.assets?.['<photo>'], asset);
});
