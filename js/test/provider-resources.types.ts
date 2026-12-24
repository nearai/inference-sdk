import {
  type anthropic,
  type ChatCompletion,
  type ChatCompletionsStream,
  type CreateEmbeddingResponse,
  createChatCompletion,
  createEmbedding,
  createMessage,
  createResponse,
  createResponseReceipt,
  type EmbeddingCreateParams,
  type InferenceClient,
  type InferenceOptions,
  type Message,
  type MessagesStream,
  type openai,
  type Response,
  type ResponsesStream,
  type SystemOneDecision,
  systemOne,
  typesafe,
  verifyDeployment,
} from '../src/browser';
import * as node from '../src/node';

declare const client: InferenceClient;

// Keep the native provider overloads.
client.chat.completions
  .create satisfies openai.OpenAI.Chat.Completions['create'];
client.embeddings.create satisfies openai.OpenAI.Embeddings['create'];
client.responses.create satisfies openai.OpenAI.Responses['create'];
client.messages.create satisfies anthropic.Anthropic.Messages['create'];

// @ts-expect-error The verified transport only supports creation.
client.responses.retrieve;

declare const model: string;
declare const stream: boolean;
const chat = { model, messages: [] };
const options: InferenceOptions = {
  apiKey: 'test',
  receipt: createResponseReceipt(),
};
const responses = { model, input: 'hello' };
const messages = { ...chat, max_tokens: 10 };
createChatCompletion(chat, options) satisfies openai.APIPromise<ChatCompletion>;
createChatCompletion({
  ...chat,
  stream: true,
}) satisfies openai.APIPromise<ChatCompletionsStream>;
createChatCompletion({ ...chat, stream }) satisfies openai.APIPromise<
  ChatCompletion | ChatCompletionsStream
>;

const embedding = { model, input: [[1, 2]] } satisfies EmbeddingCreateParams;
embedding satisfies openai.EmbeddingCreateParams;
createEmbedding(embedding, options, {
  maxRetries: 1,
}) satisfies openai.APIPromise<CreateEmbeddingResponse>;
createEmbedding({
  ...embedding,
  encoding_format: 'float',
}) satisfies openai.APIPromise<openai.CreateEmbeddingResponse>;
const encoded = await node.createEmbedding(
  { ...embedding, encoding_format: 'base64' },
  { fetch },
);
encoded.data[0].embedding satisfies string;
encoded.id satisfies string | undefined;
declare const encoding: 'float' | 'base64';
const dynamic = { ...embedding, encoding_format: encoding };
const fromClient = await client.embeddings.create(dynamic);
const standalone = await createEmbedding(dynamic);
fromClient.data[0].embedding satisfies number[] | string;
standalone.data[0].embedding satisfies number[] | string;
// @ts-expect-error A runtime encoding can also return a base64 string.
fromClient.data[0].embedding satisfies number[];
// @ts-expect-error The standalone operation has the same encoding rules.
standalone.data[0].embedding satisfies number[];
// @ts-expect-error Embeddings cannot stream.
createEmbedding({ ...embedding, stream: true });

createResponse(responses) satisfies openai.APIPromise<Response>;
createResponse({
  ...responses,
  stream: true,
}) satisfies openai.APIPromise<ResponsesStream>;
createResponse({ ...responses, stream }) satisfies openai.APIPromise<
  Response | ResponsesStream
>;
createMessage(messages) satisfies anthropic.APIPromise<Message>;
createMessage({
  ...messages,
  stream: true,
}) satisfies anthropic.APIPromise<MessagesStream>;
createMessage({ ...messages, stream }) satisfies anthropic.APIPromise<
  Message | MessagesStream
>;

const questions = { billing: typesafe.noul('Is this a billing request?') };
systemOne({
  model,
  state: { message: 'hello' },
  questions,
}) satisfies typesafe.APIPromise<SystemOneDecision<typeof questions>>;

node.createChatCompletion(chat, { fetch });
// @ts-expect-error Verification settings belong to verifyDeployment.
createChatCompletion(chat, { goldenMeasurements: true });
// @ts-expect-error Responses require a model.
createResponse({ input: 'hello' });
// @ts-expect-error Session lifetime belongs to a client.
verifyDeployment(model, { attestationCacheTimeToLiveMs: 0 });
// @ts-expect-error Encryption is selected when sending a request.
verifyDeployment(model, { e2ee: true });
// @ts-expect-error Preflight verifies keys independently of the wire version.
node.verifyDeployment(model, { e2eeVersion: 4 });
