import {
  type anthropic,
  type Base64EmbeddingResponse,
  type ChatCompletion,
  type ChatCompletionsCreateParams,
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
  type MessagesCreateParams,
  type MessagesStream,
  type openai,
  type Response,
  type ResponsesCreateParams,
  type ResponsesStream,
  type SystemOneDecision,
  type SystemOneParams,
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
client.messages.create satisfies anthropic.Anthropic.Messages['create'];

// @ts-expect-error The verified transport only supports creation.
client.responses.retrieve;

declare const model: string;
declare const stream: boolean;
const chat: ChatCompletionsCreateParams = { model, messages: [] };
const options: InferenceOptions = {
  apiKey: 'test',
  receipt: createResponseReceipt(),
};
const responses: ResponsesCreateParams = { model, input: 'hello' };
const messages: MessagesCreateParams = { model, messages: [], max_tokens: 10 };
client.chat.completions.create(
  chat,
) satisfies openai.APIPromise<ChatCompletion>;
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
encoded satisfies Base64EmbeddingResponse;
encoded.data[0].embedding satisfies string;
encoded.id satisfies string;
declare const encoding: 'float' | 'base64';
const dynamic = { ...embedding, encoding_format: encoding };
const fromClient = await client.embeddings.create(dynamic);
fromClient.id satisfies string;
const standalone = await createEmbedding(dynamic);
fromClient.data[0].embedding satisfies number[] | string;
standalone.data[0].embedding satisfies number[] | string;
// @ts-expect-error A runtime encoding can also return a base64 string.
fromClient.data[0].embedding satisfies number[];
// @ts-expect-error The standalone operation has the same encoding rules.
standalone.data[0].embedding satisfies number[];
// @ts-expect-error Embeddings cannot stream.
createEmbedding({ ...embedding, stream: true });

const image = { model, prompt: 'a sailboat' };
(await client.images.generate(image)).id satisfies string;
(await node.generateImage(image, { fetch })).id satisfies string;
// @ts-expect-error Image generation is non-streaming.
node.generateImage({ ...image, stream: true });
// @ts-expect-error The model selects the deployment.
client.images.generate({ prompt: 'a sailboat' });

client.responses.create(responses) satisfies openai.APIPromise<Response>;
client.responses.create({
  ...responses,
  stream: true,
}) satisfies openai.APIPromise<ResponsesStream>;
client.responses.create({ ...responses, stream }) satisfies openai.APIPromise<
  Response | ResponsesStream
>;
createResponse(responses) satisfies openai.APIPromise<Response>;
createResponse({
  ...responses,
  stream: true,
}) satisfies openai.APIPromise<ResponsesStream>;
createResponse({ ...responses, stream }) satisfies openai.APIPromise<
  Response | ResponsesStream
>;
client.messages.create(messages) satisfies anthropic.APIPromise<Message>;
createMessage(messages) satisfies anthropic.APIPromise<Message>;
createMessage({
  ...messages,
  stream: true,
}) satisfies anthropic.APIPromise<MessagesStream>;
createMessage({ ...messages, stream }) satisfies anthropic.APIPromise<
  Message | MessagesStream
>;

const questions = { billing: typesafe.noul('Is this a billing request?') };
const decision: SystemOneParams<typeof questions> = {
  model,
  state: { message: 'hello' },
  questions,
};
client.systemOne(decision) satisfies typesafe.APIPromise<
  SystemOneDecision<typeof questions>
>;
systemOne(decision) satisfies typesafe.APIPromise<
  SystemOneDecision<typeof questions>
>;

node.createChatCompletion(chat, { fetch });
// @ts-expect-error Verification settings belong to verifyDeployment.
createChatCompletion(chat, { goldenMeasurements: true });
// @ts-expect-error The client needs a model for deployment verification.
client.responses.create({ input: 'hello' });
// @ts-expect-error Standalone Responses also require a model.
createResponse({ input: 'hello' });
// @ts-expect-error Session lifetime belongs to a client.
verifyDeployment(model, { attestationCacheTimeToLiveMs: 0 });
// @ts-expect-error Encryption is selected when sending a request.
verifyDeployment(model, { e2ee: true });
// @ts-expect-error Preflight verifies keys independently of the wire version.
node.verifyDeployment(model, { e2eeVersion: 4 });
