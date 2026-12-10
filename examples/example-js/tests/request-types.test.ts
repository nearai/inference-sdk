import assert from 'node:assert/strict';
import { test } from 'node:test';
import type {
  ChatCompletionsCreateParams,
  MessagesCreateParams,
  ResponsesCreateParams,
  SystemOneParams,
} from '@nearai/inference-sdk';
import type * as ant from '@nearai/inference-sdk/ant';
import type * as openai from '@nearai/inference-sdk/openai';
import * as typesafe from '@nearai/inference-sdk/typesafe';

test('provider parameters fit the public inference methods', () => {
  const fn: openai.shared.FunctionDefinition = { name: 'lookup' };
  const chat: ChatCompletionsCreateParams = {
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
  const response: ResponsesCreateParams = { model: 'model', tools: [tool] };
  const anthropicTool: ant.Tool = {
    name: 'lookup',
    input_schema: { type: 'object' },
  };
  const message: MessagesCreateParams = {
    model: 'model',
    messages: [],
    max_tokens: 1,
    tools: [anthropicTool],
  };
  const asset = new typesafe.Image(new Uint8Array([1]));
  const decision: SystemOneParams = {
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
