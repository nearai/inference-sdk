package nearai

import (
	"context"

	aoption "github.com/anthropics/anthropic-sdk-go/v2/option"
	asse "github.com/anthropics/anthropic-sdk-go/v2/packages/ssestream"
	"github.com/openai/openai-go/v3/option"
	"github.com/openai/openai-go/v3/packages/ssestream"
)

type standaloneCall struct {
	key     *ModelKey
	receipt *ResponseReceipt
}

func (o ChatCompletionOptions) standalone() (*inference, error) {
	return newStandalone(InferenceOptions{
		ClientOptions: o.ClientOptions, MaxRetries: o.MaxRetries, SigningAlgo: o.SigningAlgo,
		E2EE: o.E2EE, E2EEVersion: o.E2EEVersion, ModelKeyMode: o.ModelKeyMode,
	}, o.ModelKey, o.Receipt)
}

func (o EmbeddingOptions) standalone() (*inference, error) {
	return newStandalone(InferenceOptions{
		ClientOptions: o.ClientOptions, MaxRetries: o.MaxRetries, SigningAlgo: o.SigningAlgo, E2EE: o.E2EE,
	}, o.ModelKey, o.Receipt)
}

func (o ResponseOptions) standalone() (*inference, error) {
	return newStandalone(InferenceOptions{ClientOptions: o.ClientOptions, MaxRetries: o.MaxRetries, SigningAlgo: o.SigningAlgo}, o.ModelKey, o.Receipt)
}

func (o MessageOptions) standalone() (*inference, error) {
	return newStandalone(InferenceOptions{ClientOptions: o.ClientOptions, MaxRetries: o.MaxRetries, SigningAlgo: o.SigningAlgo}, nil, o.Receipt)
}

// Standalone calls borrow the caller's transport and have no session or cache.
func newStandalone(o InferenceOptions, modelKey *ModelKey, receipt *ResponseReceipt) (*inference, error) {
	if o.MaxRetries < 0 {
		return nil, detail("api.invalid_input", "field", "MaxRetries")
	}
	if modelKey != nil {
		if o.SigningAlgo != "" && o.SigningAlgo != modelKey.SigningAlgo {
			return nil, invalidOption("SigningAlgo", "unsupported_value")
		}
		o.SigningAlgo = modelKey.SigningAlgo
		mode, err := modelKey.resolveMode(o.ModelKeyMode)
		if err != nil {
			return nil, err
		}
		o.ModelKeyMode = mode
	}
	if o.SigningAlgo != "" && o.SigningAlgo.addressSize() == 0 {
		return nil, invalidOption("SigningAlgo", "unsupported_value")
	}
	if err := o.validateEncryption(); err != nil {
		return nil, err
	}
	if o.E2EE && modelKey == nil {
		err := invalidOption("ModelKey", "unsupported_value")
		err.Details["expected"] = "a model key for E2EE"
		return nil, err
	}
	call := &standaloneCall{receipt: receipt}
	if modelKey != nil {
		key, err := canonicalModelKey(*modelKey)
		if err != nil {
			return nil, failure("e2ee.model_public_key_invalid", err)
		}
		call.key = &key
	}
	api, err := newCloudAPI(o.ClientOptions)
	if err != nil {
		return nil, err
	}
	if receipt != nil {
		if err := receipt.claim(); err != nil {
			return nil, err
		}
	}
	return &inference{options: o, api: api, ctx: context.Background(), standalone: call}, nil
}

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

// NewEmbedding returns OpenAI embeddings. Responses without an ID have no receipt.
func NewEmbedding(ctx context.Context, params EmbeddingsNewParams, o EmbeddingOptions, opts ...option.RequestOption) (*CreateEmbeddingResponse, error) {
	c, err := o.standalone()
	if err != nil {
		return nil, err
	}
	return EmbeddingsService{client: c}.New(ctx, params, opts...)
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
