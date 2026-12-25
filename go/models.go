package nearai

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"net/url"
	"strconv"
)

type ModelPricing struct {
	Input          float64 `json:"input"`
	Output         float64 `json:"output"`
	Prompt         string  `json:"prompt"`
	Completion     string  `json:"completion"`
	Image          string  `json:"image"`
	Request        string  `json:"request"`
	InputCacheRead *string `json:"input_cache_read,omitempty"`
}

type UpcomingModelPricing struct {
	EffectiveAt string         `json:"effective_at"`
	Pricing     ModelPricing   `json:"pricing"`
	TextPricing map[string]any `json:"textPricing,omitempty"`
}

type ModelArchitecture struct {
	InputModalities  []string `json:"inputModalities"`
	OutputModalities []string `json:"outputModalities"`
}

type ModelTopProvider struct {
	ContextLength       *int64 `json:"context_length,omitempty"`
	MaxCompletionTokens *int64 `json:"max_completion_tokens,omitempty"`
	IsModerated         bool   `json:"is_moderated"`
}

type ModelDatacenter struct {
	CountryCode string `json:"country_code"`
}

type ModelOpenRouter struct {
	Slug string `json:"slug"`
}

type Model struct {
	ID                          string                `json:"id"`
	Object                      string                `json:"object"`
	Created                     int64                 `json:"created"`
	OwnedBy                     string                `json:"owned_by"`
	Name                        *string               `json:"name,omitempty"`
	HuggingFaceID               *string               `json:"hugging_face_id,omitempty"`
	Quantization                *string               `json:"quantization,omitempty"`
	Pricing                     *ModelPricing         `json:"pricing,omitempty"`
	UpcomingPricing             *UpcomingModelPricing `json:"upcoming_pricing,omitempty"`
	TextPricing                 map[string]any        `json:"textPricing,omitempty"`
	ContextLength               *int64                `json:"context_length,omitempty"`
	MaxOutputLength             *int64                `json:"max_output_length,omitempty"`
	Architecture                *ModelArchitecture    `json:"architecture,omitempty"`
	InputModalities             []string              `json:"input_modalities,omitempty"`
	OutputModalities            []string              `json:"output_modalities,omitempty"`
	SupportedSamplingParameters []string              `json:"supported_sampling_parameters"`
	SupportedFeatures           []string              `json:"supported_features"`
	IsReady                     *bool                 `json:"is_ready,omitempty"`
	DeprecationDate             *string               `json:"deprecation_date,omitempty"`
	SuccessorModelID            *string               `json:"successor_model_id,omitempty"`
	Description                 *string               `json:"description,omitempty"`
	TopProvider                 *ModelTopProvider     `json:"top_provider,omitempty"`
	Datacenters                 []ModelDatacenter     `json:"datacenters,omitempty"`
	OpenRouter                  *ModelOpenRouter      `json:"openrouter,omitempty"`
}

type ModelList struct {
	Object string  `json:"object"`
	Data   []Model `json:"data"`
}

type DecimalPrice struct {
	Amount   int64  `json:"amount"`
	Scale    int64  `json:"scale"`
	Currency string `json:"currency"`
}

type ModelCatalogPricing struct {
	InputCostPerToken     DecimalPrice   `json:"inputCostPerToken"`
	OutputCostPerToken    DecimalPrice   `json:"outputCostPerToken"`
	CostPerImage          DecimalPrice   `json:"costPerImage"`
	CacheReadCostPerToken *DecimalPrice  `json:"cacheReadCostPerToken,omitempty"`
	TextPricing           map[string]any `json:"textPricing,omitempty"`
}

type UpcomingCatalogPricing struct {
	EffectiveAt string              `json:"effectiveAt"`
	Pricing     ModelCatalogPricing `json:"pricing"`
}

type ModelCatalogMetadata struct {
	Verifiable                  bool               `json:"verifiable"`
	ContextLength               int64              `json:"contextLength"`
	ModelDisplayName            string             `json:"modelDisplayName"`
	ModelDescription            string             `json:"modelDescription"`
	ModelIcon                   *string            `json:"modelIcon,omitempty"`
	OwnedBy                     string             `json:"ownedBy"`
	Aliases                     []string           `json:"aliases,omitempty"`
	ProviderType                string             `json:"providerType"`
	ProviderConfig              map[string]any     `json:"providerConfig,omitempty"`
	AttestationSupported        bool               `json:"attestationSupported"`
	Architecture                *ModelArchitecture `json:"architecture,omitempty"`
	InferenceURL                *string            `json:"inferenceUrl,omitempty"`
	HuggingFaceID               *string            `json:"huggingFaceId,omitempty"`
	Quantization                *string            `json:"quantization,omitempty"`
	MaxOutputLength             *int64             `json:"maxOutputLength,omitempty"`
	SupportedSamplingParameters []string           `json:"supportedSamplingParameters,omitempty"`
	SupportedFeatures           []string           `json:"supportedFeatures,omitempty"`
	Datacenters                 []ModelDatacenter  `json:"datacenters,omitempty"`
	IsReady                     *bool              `json:"isReady,omitempty"`
	DeprecationDate             *string            `json:"deprecationDate,omitempty"`
	SuccessorModelID            *string            `json:"successorModelId,omitempty"`
	OpenRouterSlug              *string            `json:"openrouterSlug,omitempty"`
	IsListed                    *bool              `json:"isListed,omitempty"`
}

type ModelCatalogEntry struct {
	ModelCatalogPricing
	ModelID         string                  `json:"modelId"`
	UpcomingPricing *UpcomingCatalogPricing `json:"upcomingPricing,omitempty"`
	Metadata        ModelCatalogMetadata    `json:"metadata"`
}

type ModelCatalog struct {
	Models []ModelCatalogEntry `json:"models"`
	Limit  int64               `json:"limit"`
	Offset int64               `json:"offset"`
	Total  int64               `json:"total"`
}

// ModelCatalogParams selects one page. Nil fields use Gateway defaults.
type ModelCatalogParams struct {
	Limit  *int
	Offset *int
}

// ModelsService reads the Gateway model catalog.
type ModelsService struct {
	client *inferenceClient
}

func (s ModelsService) requestContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if s.client.ctx.Err() != nil {
		return nil, nil, failure("api.client_closed", nil)
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(s.client.ctx, cancel)
	return ctx, func() {
		stop()
		cancel()
	}, nil
}

// List returns the models available to this Gateway client.
func (s ModelsService) List(ctx context.Context) (*ModelList, error) {
	ctx, cancel, err := s.requestContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	b, _, err := s.client.api.get(ctx, "models", nil)
	if err != nil {
		return nil, err
	}
	return decodeModelResponse[ModelList](b, func(list modelFields) bool {
		return list["object"] == "list" && list.all("data", validModel)
	})
}

// ListCatalog returns one page of the public catalog with pricing and capabilities.
func (s ModelsService) ListCatalog(ctx context.Context, params ModelCatalogParams) (*ModelCatalog, error) {
	ctx, cancel, err := s.requestContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	q := url.Values{}
	if params.Limit != nil {
		q.Set("limit", strconv.Itoa(*params.Limit))
	}
	if params.Offset != nil {
		q.Set("offset", strconv.Itoa(*params.Offset))
	}
	b, _, err := s.client.api.get(ctx, "model/list", q)
	if err != nil {
		return nil, err
	}
	return decodeModelResponse[ModelCatalog](b, func(page modelFields) bool {
		return page.has("limit", "offset", "total") && page.all("models", validCatalogEntry)
	})
}

// Retrieve returns the Gateway catalog entry for a model ID.
func (s ModelsService) Retrieve(ctx context.Context, model string) (*ModelCatalogEntry, error) {
	ctx, cancel, err := s.requestContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	b, err := s.client.api.getModel(ctx, model)
	if err != nil {
		return nil, err
	}
	return decodeModelResponse[ModelCatalogEntry](b, validCatalogEntry)
}

// Check presence on the wire because encoding/json maps absent and null
// fields to the same Go values as legitimate zero prices and false flags.
type modelFields map[string]any

// A null string array element must not silently become "". Optional *string
// fields still decode null as nil before the string decoder is reached.
var modelStrings = json.WithUnmarshalers(json.UnmarshalFromFunc(func(d *jsontext.Decoder, _ *string) error {
	if d.PeekKind() == jsontext.KindNull {
		return errors.New("expected a string")
	}
	return errors.ErrUnsupported
}))

func decodeModelResponse[T any](body []byte, valid func(modelFields) bool) (*T, error) {
	var result T
	if err := json.Unmarshal(body, &result, modelStrings); err != nil {
		return nil, failure("api.invalid_response", err)
	}
	var fields modelFields
	if err := json.Unmarshal(body, &fields); err != nil || !valid(fields) {
		return nil, failure("api.invalid_response", err)
	}
	return &result, nil
}

func (m modelFields) has(keys ...string) bool {
	for _, key := range keys {
		if m[key] == nil {
			return false
		}
	}
	return true
}

func (m modelFields) child(key string) modelFields {
	child, _ := m[key].(map[string]any)
	return child
}

func (m modelFields) all(key string, valid func(modelFields) bool) bool {
	items, ok := m[key].([]any)
	for _, item := range items {
		fields, _ := item.(map[string]any)
		if !valid(fields) {
			return false
		}
	}
	return ok
}

func validModel(m modelFields) bool {
	if m["object"] != "model" || m["id"] == "" ||
		!m.has("id", "created", "owned_by", "supported_sampling_parameters", "supported_features") {
		return false
	}
	upcoming := m.child("upcoming_pricing")
	if upcoming != nil && !upcoming.has("effective_at", "pricing") {
		return false
	}
	for _, p := range []modelFields{m.child("pricing"), upcoming.child("pricing")} {
		if p != nil && !p.has("input", "output", "prompt", "completion", "image", "request") {
			return false
		}
	}
	return (m["top_provider"] == nil || m.child("top_provider").has("is_moderated")) &&
		(m["openrouter"] == nil || m.child("openrouter").has("slug")) && validModelMetadata(m)
}

func validModelMetadata(m modelFields) bool {
	return (m["architecture"] == nil || m.child("architecture").has("inputModalities", "outputModalities")) &&
		(m["datacenters"] == nil || m.all("datacenters", func(d modelFields) bool { return d.has("country_code") }))
}

func validCatalogEntry(m modelFields) bool {
	if !m.has("modelId") || m["modelId"] == "" || !validCatalogPricing(m) {
		return false
	}
	if p := m.child("upcomingPricing"); p != nil && (!p.has("effectiveAt") || !validCatalogPricing(p.child("pricing"))) {
		return false
	}
	metadata := m.child("metadata")
	return metadata.has("verifiable", "contextLength", "modelDisplayName", "modelDescription",
		"ownedBy", "providerType", "attestationSupported") && validModelMetadata(metadata)
}

func validCatalogPricing(m modelFields) bool {
	price := func(key string) bool { return m.child(key).has("amount", "scale", "currency") }
	return price("inputCostPerToken") && price("outputCostPerToken") && price("costPerImage") &&
		(m["cacheReadCostPerToken"] == nil || price("cacheReadCostPerToken"))
}
