package nearai

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"

	ant "github.com/anthropics/anthropic-sdk-go/v2"
	aoption "github.com/anthropics/anthropic-sdk-go/v2/option"
	asse "github.com/anthropics/anthropic-sdk-go/v2/packages/ssestream"
	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/option"
	"github.com/openai/openai-go/v3/packages/ssestream"
	"github.com/openai/openai-go/v3/responses"
)

type ChatCompletionsNewParams = openai.ChatCompletionNewParams
type ChatCompletion = openai.ChatCompletion
type ChatCompletionChunk = openai.ChatCompletionChunk
type ChatCompletionsStream = *ssestream.Stream[ChatCompletionChunk]
type EmbeddingNewParams = openai.EmbeddingNewParams

// CreateEmbeddingResponse exposes the receipt ID alongside the original OpenAI result.
type CreateEmbeddingResponse struct {
	*openai.CreateEmbeddingResponse
	ID string `json:"id,omitempty"`
}

func (r *CreateEmbeddingResponse) UnmarshalJSON(data []byte) error {
	var result openai.CreateEmbeddingResponse
	if err := json.Unmarshal(data, &result); err != nil {
		return err
	}
	return r.setResult(&result, "")
}

func (r *CreateEmbeddingResponse) setResult(result *openai.CreateEmbeddingResponse, id string) error {
	if field, ok := result.JSON.ExtraFields["id"]; ok && id == "" {
		if err := json.Unmarshal([]byte(field.Raw()), &id); err != nil {
			return err
		}
	}
	*r = CreateEmbeddingResponse{CreateEmbeddingResponse: result, ID: id}
	return nil
}

type EmbeddingsService struct {
	api    openai.EmbeddingService
	client *inferenceClient
}

func (s EmbeddingsService) New(ctx context.Context, params EmbeddingNewParams, opts ...option.RequestOption) (*CreateEmbeddingResponse, error) {
	var id string
	options := s.client.openAIOptions(ctx, opts)
	if !s.client.options.E2EE && s.client.options.SigningAlgo.isMLDSA() {
		options = append(options, option.WithMiddleware(func(req *http.Request, next option.MiddlewareNext) (*http.Response, error) {
			resp, err := next(req)
			if resp != nil {
				id = resp.Header.Get("Inference-Id")
			}
			return resp, err
		}))
	}
	result, err := s.api.New(ctx, params, options...)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, failure("api.invalid_response", nil)
	}
	var response CreateEmbeddingResponse
	if err := response.setResult(result, id); err != nil {
		return nil, err
	}
	return &response, nil
}

type ImageGenerateParams = openai.ImageGenerateParams

// ImagesResponse exposes the receipt ID alongside the original OpenAI result.
type ImagesResponse struct {
	*openai.ImagesResponse
	ID string `json:"id,omitempty"`
}

func (r *ImagesResponse) UnmarshalJSON(data []byte) error {
	var result openai.ImagesResponse
	if err := json.Unmarshal(data, &result); err != nil {
		return err
	}
	return r.setResult(&result, "")
}

func (r *ImagesResponse) setResult(result *openai.ImagesResponse, id string) error {
	if field, ok := result.JSON.ExtraFields["id"]; ok && id == "" {
		if err := json.Unmarshal([]byte(field.Raw()), &id); err != nil {
			return err
		}
	}
	*r = ImagesResponse{ImagesResponse: result, ID: id}
	return nil
}

type ImagesService struct {
	api    openai.ImageService
	client *inferenceClient
}

func (s ImagesService) Generate(ctx context.Context, params ImageGenerateParams, opts ...option.RequestOption) (*ImagesResponse, error) {
	var id string
	options := s.client.openAIOptions(ctx, opts)
	if !s.client.options.E2EE && s.client.options.SigningAlgo.isMLDSA() {
		options = append(options, option.WithMiddleware(func(req *http.Request, next option.MiddlewareNext) (*http.Response, error) {
			resp, err := next(req)
			if resp != nil {
				id = resp.Header.Get("Inference-Id")
			}
			return resp, err
		}))
	}
	result, err := s.api.Generate(ctx, params, options...)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, failure("api.invalid_response", nil)
	}
	var response ImagesResponse
	if err := response.setResult(result, id); err != nil {
		return nil, err
	}
	return &response, nil
}

type ResponsesNewParams = responses.ResponseNewParams
type Response = responses.Response
type ResponseStreamEvent = responses.ResponseStreamEventUnion
type ResponsesStream = *ssestream.Stream[ResponseStreamEvent]
type MessagesNewParams = ant.MessageNewParams
type Message = ant.Message
type MessageStreamEvent = ant.MessageStreamEventUnion
type MessagesStream = *asse.Stream[MessageStreamEvent]

// TextInput constructs a string input for Responses.
func TextInput(text string) responses.ResponseNewParamsInputUnion {
	return responses.ResponseNewParamsInputUnion{OfString: openai.String(text)}
}

type ChatService struct{ Completions ChatCompletionsService }
type ChatCompletionsService = resource[ChatCompletionsNewParams, ChatCompletion, ChatCompletionsStream, option.RequestOption]
type ResponsesService = resource[ResponsesNewParams, Response, ResponsesStream, option.RequestOption]
type MessagesService = resource[MessagesNewParams, Message, MessagesStream, aoption.RequestOption]

type resource[Params, Result, Stream, Option any] interface {
	New(context.Context, Params, ...Option) (*Result, error)
	NewStreaming(context.Context, Params, ...Option) Stream
}

// Apply caller options once, then bind the verified transport for the request.
type verifiedResource[Params, Result, Stream, Option any] struct {
	api     resource[Params, Result, Stream, Option]
	options func(context.Context, []Option) []Option
}

func (r verifiedResource[P, R, S, O]) New(ctx context.Context, params P, opts ...O) (*R, error) {
	return r.api.New(ctx, params, r.options(ctx, opts)...)
}
func (r verifiedResource[P, R, S, O]) NewStreaming(ctx context.Context, params P, opts ...O) S {
	return r.api.NewStreaming(ctx, params, r.options(ctx, opts)...)
}
func verified[P, R, S, O any](api resource[P, R, S, O], options func(context.Context, []O) []O) verifiedResource[P, R, S, O] {
	return verifiedResource[P, R, S, O]{api: api, options: options}
}

// Each upstream SDK exposes RequestOption.Apply but keeps its argument type internal.
// Infer that type from a public option. Allocate a separate hook for each call.
type requestConfigHook[C any] struct {
	config    *C
	configure func() error
}

func newConfigHook[C any](_ func(*C) error) *requestConfigHook[C] { return &requestConfigHook[C]{} }
func (h *requestConfigHook[C]) Apply(cfg *C) error {
	h.config = cfg
	defer func() { h.config = nil }()
	return h.configure()
}

// Carry the selected budget into the verified transport and disable outer retries.
func retryMiddleware(count int) option.Middleware {
	return func(req *http.Request, next option.MiddlewareNext) (*http.Response, error) {
		return next(req.WithContext(WithMaxRetries(req.Context(), count)))
	}
}

func (c *inferenceClient) openAIOptions(ctx context.Context, opts []option.RequestOption) []option.RequestOption {
	initial := option.WithMaxRetries(max(0, c.retryCount(ctx)))
	hook := newConfigHook(initial.Apply)
	hook.configure = func() error {
		if c.retryCount(ctx) < 0 {
			return detail("api.invalid_input", "field", "MaxRetries")
		}
		count := hook.config.MaxRetries
		return hook.config.Apply(option.WithMaxRetries(0), option.WithMiddleware(retryMiddleware(count)))
	}
	return slices.Concat([]option.RequestOption{initial}, opts, []option.RequestOption{option.WithBaseURL(c.BaseURL()), option.WithHTTPClient(c.HTTPClient()), hook})
}

func (c *InferenceClient) messageOptions(ctx context.Context, opts []aoption.RequestOption) []aoption.RequestOption {
	initial := aoption.WithMaxRetries(max(0, c.retryCount(ctx)))
	hook := newConfigHook(initial.Apply)
	hook.configure = func() error {
		if c.retryCount(ctx) < 0 {
			return detail("api.invalid_input", "field", "MaxRetries")
		}
		count := hook.config.MaxRetries
		return hook.config.Apply(aoption.WithMaxRetries(0), aoption.WithMiddleware(retryMiddleware(count), c.routeMessages))
	}
	return slices.Concat([]aoption.RequestOption{initial}, opts, []aoption.RequestOption{aoption.WithBaseURL(c.BaseURL()), aoption.WithHTTPClient(c.HTTPClient()), hook})
}

func (c *InferenceClient) initGatewayServices() {
	chat := openai.NewChatCompletionService()
	c.Chat = ChatService{Completions: verified(&chat, c.openAIOptions)}
	c.Embeddings = EmbeddingsService{api: openai.NewEmbeddingService(), client: c.inferenceClient}
	c.Images = ImagesService{api: openai.NewImageService(), client: c.inferenceClient}
	response := responses.NewResponseService()
	c.Responses = verified(&response, c.openAIOptions)
	messages := ant.NewMessageService()
	c.Messages = verified(&messages, c.messageOptions)
}

// The Anthropic SDK appends v1/messages to the configured API prefix.
func (c *InferenceClient) routeMessages(req *http.Request, next aoption.MiddlewareNext) (*http.Response, error) {
	if req.URL.Scheme == c.api.base.Scheme && req.URL.Host == c.api.base.Host && req.URL.Path == c.api.base.Path+"v1/messages" {
		req = req.Clone(req.Context())
		req.URL.Path = c.api.base.Path + "messages"
		req.URL.RawPath = ""
	}
	return next(req)
}
