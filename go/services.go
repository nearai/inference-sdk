package nearai

import (
	"context"
	"net/http"
	"slices"

	"github.com/anthropics/anthropic-sdk-go/v2"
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
type MessagesNewParams = anthropic.MessageNewParams
type Message = anthropic.Message
type MessageStreamEvent = anthropic.MessageStreamEventUnion
type MessagesStream = *asse.Stream[MessageStreamEvent]

type ChatService struct{ Completions ChatCompletionsService }
type ChatCompletionsService = resource[ChatCompletionsNewParams, ChatCompletion, ChatCompletionsStream, option.RequestOption]
type ResponsesService = resource[ResponsesNewParams, Response, ResponsesStream, option.RequestOption]
type MessagesService = resource[MessagesNewParams, Message, MessagesStream, aoption.RequestOption]

type resource[Params, Result, Stream, Option any] interface {
	New(context.Context, Params, ...Option) (*Result, error)
	NewStreaming(context.Context, Params, ...Option) Stream
}

// verifiedResource applies the transport and retry policy after per-call options.
type verifiedResource[Params, Result, Stream, Option any] struct {
	api     resource[Params, Result, Stream, Option]
	options []Option
}

func (r verifiedResource[P, R, S, O]) New(ctx context.Context, params P, opts ...O) (*R, error) {
	return r.api.New(ctx, params, slices.Concat(opts, r.options)...)
}
func (r verifiedResource[P, R, S, O]) NewStreaming(ctx context.Context, params P, opts ...O) S {
	return r.api.NewStreaming(ctx, params, slices.Concat(opts, r.options)...)
}
func verified[P, R, S, O any](api resource[P, R, S, O], opts ...O) verifiedResource[P, R, S, O] {
	return verifiedResource[P, R, S, O]{api: api, options: opts}
}

func (c *inferenceClient) openAIOptions() []option.RequestOption {
	return []option.RequestOption{option.WithBaseURL(c.BaseURL()), option.WithHTTPClient(c.HTTPClient()), option.WithMaxRetries(0)}
}

func (c *inferenceClient) chatService() ChatService {
	chat := openai.NewChatCompletionService()
	return ChatService{Completions: verified(&chat, c.openAIOptions()...)}
}

func (c *InferenceClient) initGatewayServices() {
	response := responses.NewResponseService()
	c.Responses = verified(&response, c.openAIOptions()...)

	messages := anthropic.NewMessageService()
	c.Messages = verified(&messages, aoption.WithBaseURL(c.BaseURL()), aoption.WithMaxRetries(0), aoption.WithHTTPClient(c.HTTPClient()), aoption.WithMiddleware(c.routeMessages))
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
