package nearai

import (
	"context"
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

type ChatService struct{ Completions ChatCompletionsService }
type ChatCompletionsService = resource[ChatCompletionsNewParams, ChatCompletion, ChatCompletionsStream, option.RequestOption]
type ResponsesService = resource[ResponsesNewParams, Response, ResponsesStream, option.RequestOption]
type MessagesService = resource[MessagesNewParams, Message, MessagesStream, aoption.RequestOption]

// EmbeddingsService exposes OpenAI's non-streaming embeddings operation.
type EmbeddingsService struct{ client *inference }

func (s EmbeddingsService) New(ctx context.Context, params EmbeddingsNewParams, opts ...option.RequestOption) (*CreateEmbeddingResponse, error) {
	api := openai.NewEmbeddingService()
	return api.New(ctx, params, s.client.openAIOptions(ctx, opts)...)
}

type resource[Params, Result, Stream, Option any] interface {
	New(context.Context, Params, ...Option) (*Result, error)
	NewStreaming(context.Context, Params, ...Option) Stream
}

// Apply caller options once, then bind the verified transport for the request.
type verifiedResource[Params, Result, Stream, Option any] struct {
	api     resource[Params, Result, Stream, Option]
	options func(context.Context, []Option) []Option
}

type expectStream struct{}

func (r verifiedResource[P, R, S, O]) New(ctx context.Context, params P, opts ...O) (*R, error) {
	return r.api.New(context.WithValue(ctx, expectStream{}, false), params, r.options(ctx, opts)...)
}
func (r verifiedResource[P, R, S, O]) NewStreaming(ctx context.Context, params P, opts ...O) S {
	return r.api.NewStreaming(context.WithValue(ctx, expectStream{}, true), params, r.options(ctx, opts)...)
}
func verified[P, R, S, O any](api resource[P, R, S, O], options func(context.Context, []O) []O) verifiedResource[P, R, S, O] {
	return verifiedResource[P, R, S, O]{api: api, options: options}
}

// Both SDKs expose RequestOption.Apply but keep its config type internal.
// Infer C from the SDK's WithMaxRetries option. The first option sets the
// default, and the last reads the result after applying caller options once.
func providerRetries[C any, O interface{ Apply(*C) error }](count int, withMaxRetries func(int) O) (O, *retryHook[C]) {
	// Both SDKs panic on a negative count. Report it through Apply instead.
	return withMaxRetries(max(0, count)), &retryHook[C]{defaultRetries: count}
}

type retryHook[C any] struct {
	defaultRetries int
	config         *C
	configure      func() error
}

func (h *retryHook[C]) Apply(cfg *C) error {
	if h.defaultRetries < 0 {
		return detail("api.invalid_input", "field", "MaxRetries")
	}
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

func (c *inference) openAIOptions(ctx context.Context, opts []option.RequestOption) []option.RequestOption {
	initial, hook := providerRetries(c.retryCount(ctx), option.WithMaxRetries)
	hook.configure = func() error {
		count := hook.config.MaxRetries
		return hook.config.Apply(option.WithMaxRetries(0), option.WithMiddleware(retryMiddleware(count)))
	}
	return slices.Concat([]option.RequestOption{initial}, opts, []option.RequestOption{
		option.WithBaseURL(c.BaseURL()), option.WithHTTPClient(c.HTTPClient()), hook,
	})
}

func (c *inference) messageOptions(ctx context.Context, opts []aoption.RequestOption) []aoption.RequestOption {
	initial, hook := providerRetries(c.retryCount(ctx), aoption.WithMaxRetries)
	hook.configure = func() error {
		count := hook.config.MaxRetries
		return hook.config.Apply(aoption.WithMaxRetries(0), aoption.WithMiddleware(retryMiddleware(count), c.routeMessages))
	}
	return slices.Concat([]aoption.RequestOption{initial}, opts, []aoption.RequestOption{
		aoption.WithBaseURL(c.BaseURL()), aoption.WithHTTPClient(c.HTTPClient()), hook,
	})
}

func (c *inference) chatCompletions() ChatCompletionsService {
	api := openai.NewChatCompletionService()
	return verified(&api, c.openAIOptions)
}

func (c *inference) responsesService() ResponsesService {
	api := responses.NewResponseService()
	return verified(&api, c.openAIOptions)
}

func (c *inference) messagesService() MessagesService {
	api := ant.NewMessageService()
	return verified(&api, c.messageOptions)
}

// The Anthropic SDK appends v1/messages to the configured API prefix.
func (c *inference) routeMessages(req *http.Request, next aoption.MiddlewareNext) (*http.Response, error) {
	if req.URL.Scheme == c.api.base.Scheme && req.URL.Host == c.api.base.Host && req.URL.Path == c.api.base.Path+"v1/messages" {
		req = req.Clone(req.Context())
		req.URL.Path = c.api.base.Path + messagesEndpoint.path
		req.URL.RawPath = ""
	}
	return next(req)
}
