import assert from 'node:assert/strict';
import { test } from 'node:test';
import { type ant, type openai, typesafe } from '@nearai/inference-sdk';

// @ts-expect-error System One request types are exported through typesafe.
export type FormerRootRequest = import('@nearai/inference-sdk').SystemOneParams;

test('provider parameters fit the public inference methods', () => {
  const fn: openai.shared.FunctionDefinition = { name: 'lookup' };
  const chat: openai.ChatCompletionsCreateParams = {
    model: 'model',
    messages: [],
    tools: [{ type: 'function', function: fn }],
  };
  const tool: openai.responses.FunctionTool = {
    type: 'function',
    name: 'lookup',
    parameters: {},
    strict: false,
  };
  const response: openai.ResponsesCreateParams = {
    model: 'model',
    tools: [tool],
  };
  const anthropicTool: ant.Tool = {
    name: 'lookup',
    input_schema: { type: 'object' },
  };
  const message: ant.MessagesCreateParams = {
    model: 'model',
    messages: [],
    max_tokens: 1,
    tools: [anthropicTool],
  };
  const asset = new typesafe.Image(new Uint8Array([1]));
  const decision: typesafe.SystemOneParams = {
    model: 'model',
    state: '<photo>',
    assets: { '<photo>': asset },
    questions: { visible: typesafe.noul('Is it visible?') },
  };
  assert.equal(chat.tools?.length, 1);
  assert.equal(response.tools?.[0], tool);
  assert.equal(message.tools?.[0], anthropicTool);
  assert.equal(decision.assets?.['<photo>'], asset);
});
