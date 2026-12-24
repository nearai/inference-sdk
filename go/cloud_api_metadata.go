package nearai

import (
	"context"
	"net/url"
)

// ModelAttestationCapabilities describes the Gateway's attestation support for a model.
type ModelAttestationCapabilities struct {
	ModelID              string `json:"model_id"`
	ProviderType         string `json:"provider_type"`
	AttestationSupported bool   `json:"attestation_supported"`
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

// Preflight reads only the policy fields over the verified transport.
func (c *cloudAPI) modelAttestationCapabilities(ctx context.Context, model string) (ModelAttestationCapabilities, error) {
	if err := validateModelPath(model); err != nil {
		return ModelAttestationCapabilities{}, err
	}
	data, _, err := c.get(ctx, "model_metadata", "model/"+url.PathEscape(model), nil)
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

// SupportsNearModelAttestation reports whether the Gateway should provide NEAR model reports.
func SupportsNearModelAttestation(metadata ModelAttestationCapabilities) bool {
	return metadata.ProviderType == "vllm" && metadata.AttestationSupported
}
