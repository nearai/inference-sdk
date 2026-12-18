package nearai

import (
	"context"
	"encoding/json"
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

// List returns the models available to this Gateway client.
func (s ModelsService) List(ctx context.Context) (*ModelList, error) {
	if s.client.ctx.Err() != nil {
		return nil, failure("api.client_closed", nil)
	}
	b, _, err := s.client.api.get(ctx, "models", nil)
	if err != nil {
		return nil, err
	}
	var list ModelList
	if err := json.Unmarshal(b, &list); err != nil || list.Object != "list" || list.Data == nil {
		return nil, failure("api.invalid_response", err)
	}
	for _, model := range list.Data {
		if model.Object != "model" || model.ID == "" {
			return nil, failure("api.invalid_response", nil)
		}
	}
	return &list, nil
}

// ListCatalog returns one page of the public catalog with pricing and capabilities.
func (s ModelsService) ListCatalog(ctx context.Context, params ModelCatalogParams) (*ModelCatalog, error) {
	if s.client.ctx.Err() != nil {
		return nil, failure("api.client_closed", nil)
	}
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
	var page ModelCatalog
	if err := json.Unmarshal(b, &page); err != nil || page.Models == nil {
		return nil, failure("api.invalid_response", err)
	}
	for _, model := range page.Models {
		if model.ModelID == "" {
			return nil, failure("api.invalid_response", nil)
		}
	}
	return &page, nil
}

// Retrieve returns the Gateway catalog entry for a model ID.
func (s ModelsService) Retrieve(ctx context.Context, model string) (*ModelCatalogEntry, error) {
	if s.client.ctx.Err() != nil {
		return nil, failure("api.client_closed", nil)
	}
	b, err := s.client.api.getModel(ctx, model)
	if err != nil {
		return nil, err
	}
	var entry ModelCatalogEntry
	if err := json.Unmarshal(b, &entry); err != nil || entry.ModelID == "" {
		return nil, failure("api.invalid_response", err)
	}
	return &entry, nil
}
