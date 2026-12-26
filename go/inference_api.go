package nearai

import (
	"context"

	aoption "github.com/anthropics/anthropic-sdk-go/v2/option"
	asse "github.com/anthropics/anthropic-sdk-go/v2/packages/ssestream"
	"github.com/openai/openai-go/v3/option"
	"github.com/openai/openai-go/v3/packages/ssestream"
)

// NewChatCompletion sends one OpenAI Chat Completions request.
func NewChatCompletion(ctx context.Context, params ChatCompletionsNewParams, o ChatCompletionOptions, opts ...option.RequestOption) (*ChatCompletion, error) {
	c, err := o.standalone()
	if err != nil {
		return nil, err
	}
	return c.chatCompletions().New(ctx, params, opts...)
}

// NewChatCompletionStreaming starts one OpenAI Chat Completions stream.
// Close the stream when finished, and check its Err method for failures.
func NewChatCompletionStreaming(ctx context.Context, params ChatCompletionsNewParams, o ChatCompletionOptions, opts ...option.RequestOption) ChatCompletionsStream {
	c, err := o.standalone()
	if err != nil {
		return ssestream.NewStream[ChatCompletionChunk](nil, err)
	}
	return c.chatCompletions().NewStreaming(ctx, params, opts...)
}

// NewEmbedding returns embeddings and their receipt ID.
func NewEmbedding(ctx context.Context, params EmbeddingNewParams, o EmbeddingOptions, opts ...option.RequestOption) (*CreateEmbeddingResponse, error) {
	c, err := o.standalone()
	if err != nil {
		return nil, err
	}
	return EmbeddingsService{client: c}.New(ctx, params, opts...)
}

// GenerateImage generates images and returns their receipt ID.
func GenerateImage(ctx context.Context, params ImageGenerateParams, o ImageGenerationOptions, opts ...option.RequestOption) (*ImagesResponse, error) {
	c, err := o.standalone()
	if err != nil {
		return nil, err
	}
	return ImagesService{client: c}.Generate(ctx, params, opts...)
}

// NewResponse sends one OpenAI Responses request.
func NewResponse(ctx context.Context, params ResponsesNewParams, o ResponseOptions, opts ...option.RequestOption) (*Response, error) {
	c, err := o.standalone()
	if err != nil {
		return nil, err
	}
	return c.responsesService().New(ctx, params, opts...)
}

// NewResponseStreaming starts one OpenAI Responses stream.
// Close the stream when finished, and check its Err method for failures.
func NewResponseStreaming(ctx context.Context, params ResponsesNewParams, o ResponseOptions, opts ...option.RequestOption) ResponsesStream {
	c, err := o.standalone()
	if err != nil {
		return ssestream.NewStream[ResponseStreamEvent](nil, err)
	}
	return c.responsesService().NewStreaming(ctx, params, opts...)
}

// NewMessage sends one Anthropic Messages request.
func NewMessage(ctx context.Context, params MessagesNewParams, o MessageOptions, opts ...aoption.RequestOption) (*Message, error) {
	c, err := o.standalone()
	if err != nil {
		return nil, err
	}
	return c.messagesService().New(ctx, params, opts...)
}

// NewMessageStreaming starts one Anthropic Messages stream.
// Close the stream when finished, and check its Err method for failures.
func NewMessageStreaming(ctx context.Context, params MessagesNewParams, o MessageOptions, opts ...aoption.RequestOption) MessagesStream {
	c, err := o.standalone()
	if err != nil {
		return asse.NewStream[MessageStreamEvent](nil, err)
	}
	return c.messagesService().NewStreaming(ctx, params, opts...)
}
