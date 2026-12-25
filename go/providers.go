package nearai

import (
	"context"
	"errors"
	"net/http"
	"slices"

	ant "github.com/anthropics/anthropic-sdk-go/v2"
	aoption "github.com/anthropics/anthropic-sdk-go/v2/option"
	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/option"
	"github.com/openai/openai-go/v3/responses"
)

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

// Each provider owns its retry loop. A local failure must never cause
// a second submission of the prompt, even if the SDK retries transport errors.
type providerRequest struct {
	client       *inference
	selectTarget selectTarget
	failure      error
}

func (c *inference) providerClient(count int) *http.Client {
	req := &providerRequest{client: c, selectTarget: c.startRequest()}
	if count < 0 {
		req.failure = detail("api.invalid_input", "field", "MaxRetries")
	}
	client := c.HTTPClient()
	client.Transport = req
	return client
}

func (p *providerRequest) RoundTrip(req *http.Request) (*http.Response, error) {
	if p.failure != nil {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, p.failure
	}
	req = req.Clone(req.Context())
	req.Header.Del("Api-Key")
	req.Header.Del("X-Api-Key")
	input, err := p.client.parseRequest(req, p.selectTarget)
	if err != nil {
		p.failure = err
		return nil, err
	}
	res, err := p.client.execute(input, sendOnce)
	var transient transientSendError
	if err != nil && req.Context().Err() == nil && !errors.As(err, &transient) {
		p.failure = err
	}
	return res, err
}

func sendOnce(_ context.Context, send func() (*http.Response, error)) (*http.Response, error) {
	return send()
}

func (c *inference) openAIOptions(ctx context.Context, opts []option.RequestOption) []option.RequestOption {
	count := c.retryCount(ctx)
	return slices.Concat([]option.RequestOption{option.WithMaxRetries(max(0, count))}, opts, []option.RequestOption{
		option.WithBaseURL(c.BaseURL()), option.WithHTTPClient(c.providerClient(count)),
	})
}

func (c *inference) messageOptions(ctx context.Context, opts []aoption.RequestOption) []aoption.RequestOption {
	count := c.retryCount(ctx)
	return slices.Concat([]aoption.RequestOption{aoption.WithMaxRetries(max(0, count))}, opts, []aoption.RequestOption{
		aoption.WithBaseURL(c.BaseURL()), aoption.WithHTTPClient(c.providerClient(count)),
		aoption.WithMiddleware(c.routeMessages),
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
