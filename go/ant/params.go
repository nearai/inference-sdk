// Package ant provides request fields for Anthropic Messages.
package ant

import (
	upstream "github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
	"github.com/anthropics/anthropic-sdk-go/v2/packages/param"
)

type Model = upstream.Model
type MessageParam = upstream.MessageParam
type ContentBlockParamUnion = upstream.ContentBlockParamUnion
type TextBlockParam = upstream.TextBlockParam
type Opt[T comparable] = param.Opt[T]
type RequestOption = option.RequestOption

func NewTextBlock(text string) ContentBlockParamUnion { return upstream.NewTextBlock(text) }

func NewUserMessage(blocks ...ContentBlockParamUnion) MessageParam {
	return upstream.NewUserMessage(blocks...)
}

func NewAssistantMessage(blocks ...ContentBlockParamUnion) MessageParam {
	return upstream.NewAssistantMessage(blocks...)
}

func String(value string) Opt[string]  { return upstream.String(value) }
func Int(value int64) Opt[int64]       { return upstream.Int(value) }
func Bool(value bool) Opt[bool]        { return upstream.Bool(value) }
func Float(value float64) Opt[float64] { return upstream.Float(value) }

func WithHeader(key, value string) RequestOption { return option.WithHeader(key, value) }

// WithMaxRetries sets the number of extra attempts for this request.
func WithMaxRetries(count int) RequestOption { return option.WithMaxRetries(count) }
