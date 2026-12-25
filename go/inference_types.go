package nearai

import (
	ant "github.com/anthropics/anthropic-sdk-go/v2"
	asse "github.com/anthropics/anthropic-sdk-go/v2/packages/ssestream"
	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/packages/ssestream"
	"github.com/openai/openai-go/v3/responses"
)

type ChatCompletionsNewParams = openai.ChatCompletionNewParams
type ChatCompletion = openai.ChatCompletion
type ChatCompletionChunk = openai.ChatCompletionChunk
type ChatCompletionsStream = *ssestream.Stream[ChatCompletionChunk]
type ResponsesNewParams = responses.ResponseNewParams
type Response = responses.Response
type ResponseStreamEvent = responses.ResponseStreamEventUnion
type ResponsesStream = *ssestream.Stream[ResponseStreamEvent]
type MessagesNewParams = ant.MessageNewParams
type Message = ant.Message
type MessageStreamEvent = ant.MessageStreamEventUnion
type MessagesStream = *asse.Stream[MessageStreamEvent]
type EmbeddingsNewParams = openai.EmbeddingNewParams
type CreateEmbeddingResponse = openai.CreateEmbeddingResponse

// TextInput constructs a string input for Responses.
func TextInput(text string) responses.ResponseNewParamsInputUnion {
	return responses.ResponseNewParamsInputUnion{OfString: openai.String(text)}
}
