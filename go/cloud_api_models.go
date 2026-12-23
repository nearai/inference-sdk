package nearai

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
)

// ModelsService reads the public catalog without inference preflight.
type ModelsService struct {
	api      *cloudAPI
	lifetime context.Context
}

// ListModels returns the Gateway's OpenAI-compatible model list.
func ListModels(ctx context.Context, opts ClientOptions) (ModelList, error) {
	api, err := newCloudAPI(opts)
	if err != nil {
		return ModelList{}, err
	}
	return ModelsService{api: api}.List(ctx)
}

// ListModelCatalog returns one catalog page with pricing and capabilities.
func ListModelCatalog(ctx context.Context, opts ClientOptions, query ModelCatalogQuery) (ModelCatalog, error) {
	api, err := newCloudAPI(opts)
	if err != nil {
		return ModelCatalog{}, err
	}
	return ModelsService{api: api}.ListCatalog(ctx, query)
}

// RetrieveModel looks up a catalog entry by full model ID.
func RetrieveModel(ctx context.Context, model string, opts ClientOptions) (ModelCatalogEntry, error) {
	api, err := newCloudAPI(opts)
	if err != nil {
		return ModelCatalogEntry{}, err
	}
	return ModelsService{api: api}.Retrieve(ctx, model)
}

func (s ModelsService) get(ctx context.Context, path string, q url.Values) ([]byte, error) {
	if s.lifetime != nil {
		if s.lifetime.Err() != nil {
			return nil, failure("api.client_closed", nil)
		}
		var cancel context.CancelFunc
		ctx, cancel = withClientLifetime(ctx, s.lifetime)
		defer cancel()
	}
	data, _, err := s.api.get(ctx, "model_metadata", path, q)
	if err != nil && s.lifetime != nil && s.lifetime.Err() != nil {
		return nil, failure("api.client_closed", err)
	}
	return data, err
}

// List returns the Gateway's OpenAI-compatible model list.
func (s ModelsService) List(ctx context.Context) (ModelList, error) {
	data, err := s.get(ctx, "models", nil)
	if err != nil {
		return ModelList{}, err
	}
	return decodeModelList(data)
}

// ListCatalog returns one catalog page with pricing and capabilities.
func (s ModelsService) ListCatalog(ctx context.Context, query ModelCatalogQuery) (ModelCatalog, error) {
	q := url.Values{}
	if query.Limit != nil {
		q.Set("limit", strconv.Itoa(*query.Limit))
	}
	if query.Offset != nil {
		q.Set("offset", strconv.Itoa(*query.Offset))
	}
	data, err := s.get(ctx, "model/list", q)
	if err != nil {
		return ModelCatalog{}, err
	}
	return decodeModelCatalog(data)
}

// Retrieve looks up a catalog entry by full model ID.
func (s ModelsService) Retrieve(ctx context.Context, model string) (ModelCatalogEntry, error) {
	data, err := s.modelJSON(ctx, model)
	if err != nil {
		return ModelCatalogEntry{}, err
	}
	return decodeCatalogEntry(data, "")
}

func validateModelPath(model string) error {
	switch model {
	case "":
		return invalidOption("model", "missing_model")
	case ".", "..":
		return invalidOption("model", "unsupported_value")
	}
	return nil
}

func (s ModelsService) modelJSON(ctx context.Context, model string) ([]byte, error) {
	if err := validateModelPath(model); err != nil {
		return nil, err
	}
	return s.get(ctx, "model/"+url.PathEscape(model), nil)
}

// Preflight reads only the policy fields over the verified transport.
func (c *cloudAPI) modelAttestationCapabilities(ctx context.Context, model string) (ModelAttestationCapabilities, error) {
	data, err := ModelsService{api: c}.modelJSON(ctx, model)
	if err != nil {
		return ModelAttestationCapabilities{}, err
	}
	// An unrelated extension must not override the exact attestation flags.
	fields, err := decodeObject(data)
	if err != nil {
		return ModelAttestationCapabilities{}, err
	}
	metadata, _ := fields["metadata"].(map[string]any)
	provider, hasProvider := metadata["providerType"].(string)
	supported, hasSupported := metadata["attestationSupported"].(bool)
	if !hasProvider || !hasSupported {
		return ModelAttestationCapabilities{}, failure("api.invalid_response", nil)
	}
	return ModelAttestationCapabilities{ModelID: model, ProviderType: provider, AttestationSupported: supported}, nil
}

// SupportsNearModelAttestation reports whether the Gateway should provide
// NEAR model reports for these capabilities or catalog metadata.
func SupportsNearModelAttestation[T ModelAttestationCapabilities | ModelCatalogMetadata](metadata T) bool {
	var provider string
	var supported bool
	switch m := any(metadata).(type) {
	case ModelAttestationCapabilities:
		provider, supported = m.ProviderType, m.AttestationSupported
	case ModelCatalogMetadata:
		provider, supported = m.ProviderType, m.AttestationSupported
	}
	return provider == "vllm" && supported
}

// Check presence separately because json.Unmarshal accepts null for zero-valued
// fields such as an unpriced image, an unlisted model or a zero offset.
func modelFields(data []byte, prefix string, names ...string) (map[string]json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, failure("api.invalid_response", err)
	}
	for _, name := range names {
		if value := fields[name]; len(value) == 0 || string(value) == "null" {
			return nil, detail("api.invalid_response", "path", prefix+name)
		}
	}
	return fields, nil
}

func decodeModelList(data []byte) (ModelList, error) {
	var list struct {
		Object string            `json:"object"`
		Data   []json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(data, &list); err != nil || list.Object != "list" || list.Data == nil {
		return ModelList{}, failure("api.invalid_response", err)
	}
	out := ModelList{Object: list.Object, Data: make([]Model, len(list.Data))}
	for i, raw := range list.Data {
		item := &out.Data[i]
		if err := json.Unmarshal(raw, item); err != nil {
			return ModelList{}, failure("api.invalid_response", err)
		}
		prefix := fmt.Sprintf("data[%d].", i)
		if item.ID == "" {
			return ModelList{}, detail("api.invalid_response", "path", prefix+"id")
		}
		if item.Object != "model" {
			return ModelList{}, detail("api.invalid_response", "path", prefix+"object")
		}
		fields, err := modelFields(raw, prefix, "created", "owned_by", "supported_sampling_parameters", "supported_features")
		if err != nil {
			return ModelList{}, err
		}
		if item.Pricing != nil {
			if err := checkModelPricing(fields["pricing"], prefix+"pricing."); err != nil {
				return ModelList{}, err
			}
		}
		if item.UpcomingPricing != nil {
			upcoming, err := modelFields(fields["upcoming_pricing"], prefix+"upcoming_pricing.", "effective_at", "pricing")
			if err != nil {
				return ModelList{}, err
			}
			if err = checkModelPricing(upcoming["pricing"], prefix+"upcoming_pricing.pricing."); err != nil {
				return ModelList{}, err
			}
		}
		if item.TopProvider != nil {
			if _, err := modelFields(fields["top_provider"], prefix+"top_provider.", "is_moderated"); err != nil {
				return ModelList{}, err
			}
		}
		if item.OpenRouter != nil {
			if _, err := modelFields(fields["openrouter"], prefix+"openrouter.", "slug"); err != nil {
				return ModelList{}, err
			}
		}
		if err := checkModelDetails(fields, prefix, "input_modalities", "output_modalities", "supported_sampling_parameters", "supported_features"); err != nil {
			return ModelList{}, err
		}
	}
	return out, nil
}

func checkModelPricing(data []byte, prefix string) error {
	_, err := modelFields(data, prefix, "input", "output", "prompt", "completion", "image", "request")
	return err
}

// encoding/json silently decodes a null string element as an empty string.
// An optional array may itself be null, but its entries must be strings.
func checkModelStrings(fields map[string]json.RawMessage, prefix string, names ...string) error {
	for _, name := range names {
		raw := fields[name]
		if raw == nil {
			continue
		}
		var values []*string
		if err := json.Unmarshal(raw, &values); err != nil {
			return failure("api.invalid_response", err)
		}
		for i, value := range values {
			if value == nil {
				return detail("api.invalid_response", "path", fmt.Sprintf("%s%s[%d]", prefix, name, i))
			}
		}
	}
	return nil
}

func checkModelDetails(fields map[string]json.RawMessage, prefix string, stringArrays ...string) error {
	if err := checkModelStrings(fields, prefix, stringArrays...); err != nil {
		return err
	}
	if raw := fields["architecture"]; raw != nil && string(raw) != "null" {
		architecture, err := modelFields(raw, prefix+"architecture.", "inputModalities", "outputModalities")
		if err != nil {
			return err
		}
		if err := checkModelStrings(architecture, prefix+"architecture.", "inputModalities", "outputModalities"); err != nil {
			return err
		}
	}
	if raw := fields["datacenters"]; raw != nil {
		var items []json.RawMessage
		if err := json.Unmarshal(raw, &items); err != nil {
			return failure("api.invalid_response", err)
		}
		for i, item := range items {
			if _, err := modelFields(item, fmt.Sprintf("%sdatacenters[%d].", prefix, i), "country_code"); err != nil {
				return err
			}
		}
	}
	return nil
}

func decodeModelCatalog(data []byte) (ModelCatalog, error) {
	var page struct {
		Models []json.RawMessage `json:"models"`
		Limit  *int              `json:"limit"`
		Offset *int              `json:"offset"`
		Total  *int              `json:"total"`
	}
	if err := json.Unmarshal(data, &page); err != nil || page.Models == nil || page.Limit == nil || page.Offset == nil || page.Total == nil {
		return ModelCatalog{}, failure("api.invalid_response", err)
	}
	out := ModelCatalog{Models: make([]ModelCatalogEntry, len(page.Models)), Limit: *page.Limit, Offset: *page.Offset, Total: *page.Total}
	for i, raw := range page.Models {
		entry, err := decodeCatalogEntry(raw, fmt.Sprintf("models[%d].", i))
		if err != nil {
			return ModelCatalog{}, err
		}
		out.Models[i] = entry
	}
	return out, nil
}

func decodeCatalogEntry(data []byte, prefix string) (ModelCatalogEntry, error) {
	var out ModelCatalogEntry
	if err := json.Unmarshal(data, &out); err != nil {
		return ModelCatalogEntry{}, failure("api.invalid_response", err)
	}
	if out.ModelID == "" {
		return ModelCatalogEntry{}, detail("api.invalid_response", "path", prefix+"modelId")
	}
	fields, err := modelFields(data, prefix, "metadata")
	if err != nil {
		return ModelCatalogEntry{}, err
	}
	if err := checkCatalogPricing(fields, prefix); err != nil {
		return ModelCatalogEntry{}, err
	}
	if out.UpcomingPricing != nil {
		upcoming, err := modelFields(fields["upcomingPricing"], prefix+"upcomingPricing.", "effectiveAt", "pricing")
		if err != nil {
			return ModelCatalogEntry{}, err
		}
		pricing, err := modelFields(upcoming["pricing"], prefix+"upcomingPricing.pricing.")
		if err != nil {
			return ModelCatalogEntry{}, err
		}
		if err := checkCatalogPricing(pricing, prefix+"upcomingPricing.pricing."); err != nil {
			return ModelCatalogEntry{}, err
		}
	}
	meta, err := modelFields(fields["metadata"], prefix+"metadata.", "verifiable", "contextLength", "modelDisplayName", "modelDescription", "ownedBy", "providerType", "attestationSupported")
	if err != nil {
		return ModelCatalogEntry{}, err
	}
	if err := checkModelDetails(meta, prefix+"metadata.", "aliases", "supportedSamplingParameters", "supportedFeatures"); err != nil {
		return ModelCatalogEntry{}, err
	}
	return out, nil
}

func checkCatalogPricing(fields map[string]json.RawMessage, prefix string) error {
	for _, name := range []string{"inputCostPerToken", "outputCostPerToken", "costPerImage", "cacheReadCostPerToken"} {
		raw := fields[name]
		if len(raw) == 0 || string(raw) == "null" {
			if name == "cacheReadCostPerToken" {
				continue
			}
			return detail("api.invalid_response", "path", prefix+name)
		}
		if _, err := modelFields(raw, prefix+name+".", "amount", "scale", "currency"); err != nil {
			return err
		}
	}
	return nil
}
