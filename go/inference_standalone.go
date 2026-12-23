package nearai

import (
	"context"

	aoption "github.com/anthropics/anthropic-sdk-go/v2/option"
	asse "github.com/anthropics/anthropic-sdk-go/v2/packages/ssestream"
	"github.com/openai/openai-go/v3/option"
	"github.com/openai/openai-go/v3/packages/ssestream"
)

// Standalone calls keep a session only for retries of the same request.
func newStandalone(o InferenceOptions) (*inference, error) {
	c, err := newInference(o)
	if err != nil {
		return nil, err
	}
	c.standalone = true
	if o.Receipt != nil {
		if err := o.Receipt.claim(); err != nil {
			c.Close()
			return nil, err
		}
	}
	return c, nil
}

// NewChatCompletion sends one OpenAI Chat Completions request.
func NewChatCompletion(ctx context.Context, params ChatCompletionsNewParams, o InferenceOptions, opts ...option.RequestOption) (*ChatCompletion, error) {
	c, err := newStandalone(o)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return c.chatCompletions().New(ctx, params, opts...)
}

// NewChatCompletionStreaming starts one OpenAI Chat Completions stream.
// Close the stream when finished, and check its Err method for failures.
func NewChatCompletionStreaming(ctx context.Context, params ChatCompletionsNewParams, o InferenceOptions, opts ...option.RequestOption) ChatCompletionsStream {
	c, err := newStandalone(o)
	if err != nil {
		return ssestream.NewStream[ChatCompletionChunk](nil, err)
	}
	return c.chatCompletions().NewStreaming(ctx, params, opts...)
}

// NewResponse sends one OpenAI Responses request.
func NewResponse(ctx context.Context, params ResponsesNewParams, o InferenceOptions, opts ...option.RequestOption) (*Response, error) {
	c, err := newStandalone(o)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return c.responsesService().New(ctx, params, opts...)
}

// NewResponseStreaming starts one OpenAI Responses stream.
// Close the stream when finished, and check its Err method for failures.
func NewResponseStreaming(ctx context.Context, params ResponsesNewParams, o InferenceOptions, opts ...option.RequestOption) ResponsesStream {
	c, err := newStandalone(o)
	if err != nil {
		return ssestream.NewStream[ResponseStreamEvent](nil, err)
	}
	return c.responsesService().NewStreaming(ctx, params, opts...)
}

// NewMessage sends one Anthropic Messages request.
func NewMessage(ctx context.Context, params MessagesNewParams, o InferenceOptions, opts ...aoption.RequestOption) (*Message, error) {
	c, err := newStandalone(o)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return c.messagesService().New(ctx, params, opts...)
}

// NewMessageStreaming starts one Anthropic Messages stream.
// Close the stream when finished, and check its Err method for failures.
func NewMessageStreaming(ctx context.Context, params MessagesNewParams, o InferenceOptions, opts ...aoption.RequestOption) MessagesStream {
	c, err := newStandalone(o)
	if err != nil {
		return asse.NewStream[MessageStreamEvent](nil, err)
	}
	return c.messagesService().NewStreaming(ctx, params, opts...)
}

// NewEmbedding returns OpenAI embeddings. Responses without an ID have no receipt.
func NewEmbedding(ctx context.Context, params EmbeddingsNewParams, o InferenceOptions, opts ...option.RequestOption) (*CreateEmbeddingResponse, error) {
	c, err := newStandalone(o)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return EmbeddingsService{client: c}.New(ctx, params, opts...)
}
