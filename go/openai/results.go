package openai

import (
	upstream "github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/packages/ssestream"
	"github.com/openai/openai-go/v3/responses"
)

type ChatCompletionsNewParams = upstream.ChatCompletionNewParams
type ChatCompletion = upstream.ChatCompletion
type ChatCompletionChunk = upstream.ChatCompletionChunk
type ChatCompletionsStream = *ssestream.Stream[ChatCompletionChunk]
type ResponsesNewParams = responses.ResponseNewParams
type Response = responses.Response
type ResponseStreamEvent = responses.ResponseStreamEventUnion
type ResponsesStream = *ssestream.Stream[ResponseStreamEvent]
