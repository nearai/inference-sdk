// Package openai provides request fields for Chat Completions and Responses.
package openai

import (
	upstream "github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/option"
	"github.com/openai/openai-go/v3/packages/param"
	"github.com/openai/openai-go/v3/responses"
)

type ChatCompletionMessageParamUnion = upstream.ChatCompletionMessageParamUnion
type ChatCompletionContentPartUnionParam = upstream.ChatCompletionContentPartUnionParam
type ChatCompletionContentPartTextParam = upstream.ChatCompletionContentPartTextParam
type ChatCompletionAssistantMessageParamContentArrayOfContentPartUnion = upstream.ChatCompletionAssistantMessageParamContentArrayOfContentPartUnion
type ResponseNewParamsInputUnion = responses.ResponseNewParamsInputUnion
type Opt[T comparable] = param.Opt[T]
type RequestOption = option.RequestOption

func UserMessage[T string | []ChatCompletionContentPartUnionParam](content T) ChatCompletionMessageParamUnion {
	return upstream.UserMessage(content)
}

func SystemMessage[T string | []ChatCompletionContentPartTextParam](content T) ChatCompletionMessageParamUnion {
	return upstream.SystemMessage(content)
}

func DeveloperMessage[T string | []ChatCompletionContentPartTextParam](content T) ChatCompletionMessageParamUnion {
	return upstream.DeveloperMessage(content)
}

func AssistantMessage[T string | []ChatCompletionAssistantMessageParamContentArrayOfContentPartUnion](content T) ChatCompletionMessageParamUnion {
	return upstream.AssistantMessage(content)
}

func ToolMessage[T string | []ChatCompletionContentPartTextParam](content T, toolCallID string) ChatCompletionMessageParamUnion {
	return upstream.ToolMessage(content, toolCallID)
}

func TextContentPart(text string) ChatCompletionContentPartUnionParam {
	return upstream.TextContentPart(text)
}

// TextInput constructs a string input for Responses.
func TextInput(text string) ResponseNewParamsInputUnion {
	return ResponseNewParamsInputUnion{OfString: upstream.String(text)}
}

func String(value string) Opt[string]  { return upstream.String(value) }
func Int(value int64) Opt[int64]       { return upstream.Int(value) }
func Bool(value bool) Opt[bool]        { return upstream.Bool(value) }
func Float(value float64) Opt[float64] { return upstream.Float(value) }

func WithHeader(key, value string) RequestOption { return option.WithHeader(key, value) }

// WithMaxRetries sets the number of extra attempts for this request.
func WithMaxRetries(count int) RequestOption { return option.WithMaxRetries(count) }
