package openai

import (
	upstream "github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/responses"
)

type ChatCompletion = upstream.ChatCompletion
type ChatCompletionChunk = upstream.ChatCompletionChunk
type Response = responses.Response
type ResponseStreamEventUnion = responses.ResponseStreamEventUnion
