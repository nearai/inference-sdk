package nearai

import "context"

// Deprecated: Use ModelAttestationCapabilities.
type ModelMetadata = ModelAttestationCapabilities

// AttestationClient fetches unverified evidence.
//
// Deprecated: Use the standalone fetch functions and RetrieveModel.
type AttestationClient struct{ api *cloudAPI }

// Deprecated: Use FetchGatewayAttestation, FetchModelAttestations,
// FetchCompletionSignature or RetrieveModel with ClientOptions.
func NewAttestationClient(o ClientOptions) (*AttestationClient, error) {
	api, err := newCloudAPI(o)
	if err != nil {
		return nil, err
	}
	return &AttestationClient{api: api}, nil
}

// Deprecated: Use RetrieveModel to read the complete catalog entry.
func (c *AttestationClient) FetchModelMetadata(ctx context.Context, model string) (ModelMetadata, error) {
	return c.api.modelAttestationCapabilities(ctx, model)
}

// Deprecated: Use FetchGatewayAttestation.
func (c *AttestationClient) FetchGatewayAttestation(ctx context.Context, o FetchOptions) (FetchedGatewayAttestation, error) {
	return c.api.fetchGatewayAttestation(ctx, o)
}

// Deprecated: Use FetchModelAttestations.
func (c *AttestationClient) FetchModelAttestations(ctx context.Context, model string, o FetchOptions) (FetchedModelAttestations, error) {
	return c.api.fetchModelAttestations(ctx, model, o)
}

// Deprecated: Use FetchCompletionSignature.
func (c *AttestationClient) FetchCompletionSignature(ctx context.Context, id string, algo SigningAlgo) (CompletionSignature, error) {
	return c.api.fetchCompletionSignature(ctx, id, algo)
}
