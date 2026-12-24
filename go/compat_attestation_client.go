package nearai

import "context"

// Deprecated: Use ModelAttestationCapabilities.
type ModelMetadata = ModelAttestationCapabilities

// AttestationClient fetches unverified evidence.
//
// Deprecated: Use the standalone fetch functions and VerifyDeployment.
type AttestationClient struct{ api *cloudAPI }

// Deprecated: Use FetchGatewayAttestation, FetchModelAttestations,
// or FetchCompletionSignature with ClientOptions.
func NewAttestationClient(o ClientOptions) (*AttestationClient, error) {
	api, err := newCloudAPI(o)
	if err != nil {
		return nil, err
	}
	return &AttestationClient{api: api}, nil
}

// Deprecated: Use VerifyDeployment to check model attestation support and verify the reports.
func (c *AttestationClient) FetchModelMetadata(ctx context.Context, model string) (ModelMetadata, error) {
	return c.api.modelAttestationCapabilities(ctx, model)
}

// Deprecated: Use GatewayAttestationFetchOptions or ModelAttestationFetchOptions.
type FetchOptions struct {
	KeyMode           string // "ephemeral" selects an attested process key.
	SigningAlgo       SigningAlgo
	SigningAddress    string
	DisableTLSBinding bool
}

// Deprecated: Use FetchGatewayAttestation.
func (c *AttestationClient) FetchGatewayAttestation(ctx context.Context, o FetchOptions) (FetchedGatewayAttestation, error) {
	return c.api.fetchGatewayAttestation(ctx, o.SigningAlgo, o.SigningAddress, o.DisableTLSBinding)
}

// Deprecated: Use FetchModelAttestations.
func (c *AttestationClient) FetchModelAttestations(ctx context.Context, model string, o FetchOptions) (FetchedModelAttestations, error) {
	return c.api.fetchModelAttestations(ctx, model, ModelAttestationFetchOptions{
		SigningAlgo: o.SigningAlgo, SigningAddress: o.SigningAddress, KeyMode: o.KeyMode,
	})
}

// Deprecated: Use FetchCompletionSignature.
func (c *AttestationClient) FetchCompletionSignature(ctx context.Context, id string, algo SigningAlgo) (CompletionSignature, error) {
	return c.api.fetchCompletionSignature(ctx, id, algo)
}
