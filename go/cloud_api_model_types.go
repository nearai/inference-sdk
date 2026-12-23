package nearai

type ModelAttestationCapabilities struct {
	ModelID              string `json:"model_id"`
	ProviderType         string `json:"provider_type"`
	AttestationSupported bool   `json:"attestation_supported"`
}

// ModelCatalogQuery selects one page. Nil omits a parameter, including when
// only one of limit or offset is specified.
type ModelCatalogQuery struct {
	Limit  *int
	Offset *int
}

// ModelList is the Gateway's OpenAI-compatible model listing.
type ModelList struct {
	Object string  `json:"object"`
	Data   []Model `json:"data"`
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
	TextPricing                 map[string]any        `json:"textPricing,omitzero"`
	ContextLength               *int                  `json:"context_length,omitempty"`
	MaxOutputLength             *int                  `json:"max_output_length,omitempty"`
	Architecture                *ModelArchitecture    `json:"architecture,omitempty"`
	InputModalities             []string              `json:"input_modalities,omitzero"`
	OutputModalities            []string              `json:"output_modalities,omitzero"`
	SupportedSamplingParameters []string              `json:"supported_sampling_parameters"`
	SupportedFeatures           []string              `json:"supported_features"`
	IsReady                     *bool                 `json:"is_ready,omitempty"`
	DeprecationDate             *string               `json:"deprecation_date,omitempty"`
	SuccessorModelID            *string               `json:"successor_model_id,omitempty"`
	Description                 *string               `json:"description,omitempty"`
	TopProvider                 *ModelTopProvider     `json:"top_provider,omitempty"`
	Datacenters                 []ModelDatacenter     `json:"datacenters,omitzero"`
	OpenRouter                  *ModelOpenRouter      `json:"openrouter,omitempty"`
}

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
	TextPricing map[string]any `json:"textPricing,omitzero"`
}

type ModelArchitecture struct {
	InputModalities  []string `json:"inputModalities"`
	OutputModalities []string `json:"outputModalities"`
}

type ModelTopProvider struct {
	ContextLength       *int `json:"context_length,omitempty"`
	MaxCompletionTokens *int `json:"max_completion_tokens,omitempty"`
	IsModerated         bool `json:"is_moderated"`
}

type ModelDatacenter struct {
	CountryCode string `json:"country_code"`
}

type ModelOpenRouter struct {
	Slug string `json:"slug"`
}

// ModelCatalog is a page of Gateway pricing and model capabilities.
type ModelCatalog struct {
	Models []ModelCatalogEntry `json:"models"`
	Limit  int                 `json:"limit"`
	Offset int                 `json:"offset"`
	Total  int                 `json:"total"`
}

type ModelCatalogEntry struct {
	ModelID string `json:"modelId"`
	ModelCatalogPricing
	UpcomingPricing *UpcomingCatalogPricing `json:"upcomingPricing,omitempty"`
	Metadata        ModelCatalogMetadata    `json:"metadata"`
}

type ModelCatalogPricing struct {
	InputCostPerToken     DecimalPrice   `json:"inputCostPerToken"`
	OutputCostPerToken    DecimalPrice   `json:"outputCostPerToken"`
	CostPerImage          DecimalPrice   `json:"costPerImage"`
	CacheReadCostPerToken *DecimalPrice  `json:"cacheReadCostPerToken,omitempty"`
	TextPricing           map[string]any `json:"textPricing,omitzero"`
}

type UpcomingCatalogPricing struct {
	EffectiveAt string              `json:"effectiveAt"`
	Pricing     ModelCatalogPricing `json:"pricing"`
}

type DecimalPrice struct {
	Amount   int64  `json:"amount"`
	Scale    int    `json:"scale"`
	Currency string `json:"currency"`
}

type ModelCatalogMetadata struct {
	Verifiable                  bool               `json:"verifiable"`
	ContextLength               int                `json:"contextLength"`
	ModelDisplayName            string             `json:"modelDisplayName"`
	ModelDescription            string             `json:"modelDescription"`
	ModelIcon                   *string            `json:"modelIcon,omitempty"`
	OwnedBy                     string             `json:"ownedBy"`
	Aliases                     []string           `json:"aliases,omitzero"`
	ProviderType                string             `json:"providerType"`
	AttestationSupported        bool               `json:"attestationSupported"`
	ProviderConfig              map[string]any     `json:"providerConfig,omitzero"`
	Architecture                *ModelArchitecture `json:"architecture,omitempty"`
	InferenceURL                *string            `json:"inferenceUrl,omitempty"`
	HuggingFaceID               *string            `json:"huggingFaceId,omitempty"`
	Quantization                *string            `json:"quantization,omitempty"`
	MaxOutputLength             *int               `json:"maxOutputLength,omitempty"`
	SupportedSamplingParameters []string           `json:"supportedSamplingParameters,omitzero"`
	SupportedFeatures           []string           `json:"supportedFeatures,omitzero"`
	Datacenters                 []ModelDatacenter  `json:"datacenters,omitzero"`
	IsReady                     *bool              `json:"isReady,omitempty"`
	DeprecationDate             *string            `json:"deprecationDate,omitempty"`
	SuccessorModelID            *string            `json:"successorModelId,omitempty"`
	OpenRouterSlug              *string            `json:"openrouterSlug,omitempty"`
	IsListed                    *bool              `json:"isListed,omitempty"`
}
