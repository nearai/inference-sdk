package nearai

import (
	"context"
	"time"
)

// DirectAttestationClient fetches evidence from a direct model endpoint.
type DirectAttestationClient struct{ api *AttestationClient }

func NewDirectAttestationClient(o ClientOptions) (*DirectAttestationClient, error) {
	api, err := newAPIClient(o, true)
	if err != nil {
		return nil, err
	}
	return &DirectAttestationClient{api: api}, nil
}

// FetchModelAttestations fetches reports for the configured model endpoint.
func (c *DirectAttestationClient) FetchModelAttestations(ctx context.Context, o FetchOptions) (FetchedModelAttestations, error) {
	return c.api.FetchModelAttestations(ctx, "", o)
}
func (c *DirectAttestationClient) FetchCompletionSignature(ctx context.Context, id string, algo SigningAlgo) (CompletionSignature, error) {
	return c.api.FetchCompletionSignature(ctx, id, algo)
}

// DirectInferenceOptions uses the same E2EE opt-in as InferenceOptions.
type DirectInferenceOptions struct {
	ClientOptions
	// MaxRetries is the number of extra inference attempts. The default is zero.
	MaxRetries        int
	SigningAlgo       SigningAlgo
	E2EE              bool
	E2EEVersion       E2EEVersion
	OHTTP             bool
	AttestationTTL    *time.Duration
	ResponseTTL       *time.Duration
	ModelVerification VerificationOptions
	DeploymentPolicy  func(context.Context, string, MeasuredDeployment) error
	// Deprecated: E2EE is disabled by default. Set E2EE to enable it.
	// When true, DisableE2EE takes precedence over E2EE.
	DisableE2EE bool
}

// DirectInferenceClient provides verified Chat Completions at a direct model endpoint.
type DirectInferenceClient struct {
	*inferenceClient
	Chat ChatService
}

// NewDirectInferenceClient is experimental: no Gateway or direct TLS attestation
// binding. E2EE is opt-in, as with NewInferenceClient.
func NewDirectInferenceClient(o DirectInferenceOptions) (*DirectInferenceClient, error) {
	core, err := newInferenceClient(InferenceOptions{
		ClientOptions: o.ClientOptions, SigningAlgo: o.SigningAlgo, E2EE: o.E2EE && !o.DisableE2EE,
		MaxRetries: o.MaxRetries, E2EEVersion: o.E2EEVersion, OHTTP: o.OHTTP, AttestationTTL: o.AttestationTTL, ResponseTTL: o.ResponseTTL,
		ModelVerification: o.ModelVerification, DeploymentPolicy: o.DeploymentPolicy,
	}, true)
	if err != nil {
		return nil, err
	}
	return &DirectInferenceClient{inferenceClient: core, Chat: core.chatService()}, nil
}

// DirectAttestationVerificationResult contains the serving report and the verified model reports.
type DirectAttestationVerificationResult struct {
	VerifiedDirectModelAttestations
	VerifiedAt time.Time
}

func (c *DirectInferenceClient) Verify(ctx context.Context, model string) (DirectAttestationVerificationResult, error) {
	return c.VerifyWithOptions(ctx, model, VerifyOptions{})
}

func (c *DirectInferenceClient) VerifyWithOptions(ctx context.Context, model string, options VerifyOptions) (DirectAttestationVerificationResult, error) {
	s, err := c.getSessionWithOptions(ctx, model, options)
	if err != nil {
		return DirectAttestationVerificationResult{}, err
	}
	result := *s.direct
	result.ServingAttestation = cloneAttestation(result.ServingAttestation)
	result.Attestations = cloneAttestations(result.Attestations)
	result.SPKIFingerprints = append([]string(nil), result.SPKIFingerprints...)
	return DirectAttestationVerificationResult{result, s.result.VerifiedAt}, nil
}

// VerifyDirectModelAttestations checks every instance, even with shared signers.
// When reports contain TLS fingerprints, the serving report must match the peer.
func VerifyDirectModelAttestations(ctx context.Context, fetched FetchedModelAttestations, o VerificationOptions) (VerifiedDirectModelAttestations, error) {
	result, err := verifyDirectModelAttestations(ctx, fetched, o)
	if err == nil {
		result.ServingAttestation = cloneAttestation(result.ServingAttestation)
	}
	return result, err
}

func verifyDirectModelAttestations(ctx context.Context, fetched FetchedModelAttestations, o VerificationOptions) (VerifiedDirectModelAttestations, error) {
	var out VerifiedDirectModelAttestations
	if len(fetched.Attestations) == 0 || fetched.ServingAttestation == nil {
		return out, failure("policy.model_attestation_required", nil)
	}
	serving := -1
	fingerprints := map[string]bool{}
	for i, report := range fetched.Attestations {
		if sameAttestation(report, *fetched.ServingAttestation) {
			serving = i
		}
		verified, e := VerifyDirectModelAttestation(ctx, report, fetched.ClientBinding, o)
		if e != nil {
			return VerifiedDirectModelAttestations{}, e
		}
		out.Attestations = append(out.Attestations, verified)
		if verified.SPKIFingerprint != "" && !fingerprints[verified.SPKIFingerprint] {
			out.SPKIFingerprints = append(out.SPKIFingerprints, verified.SPKIFingerprint)
			fingerprints[verified.SPKIFingerprint] = true
		}
	}
	if serving < 0 {
		return VerifiedDirectModelAttestations{}, failure("input.invalid", nil)
	}
	out.ServingAttestation = out.Attestations[serving]
	if out.ServingAttestation.SPKIFingerprint != "" && !sameHex(out.ServingAttestation.SPKIFingerprint, fetched.ClientBinding.SPKIFingerprint) {
		return VerifiedDirectModelAttestations{}, failure("binding.spki_fingerprint_mismatch", nil)
	}
	return out, nil
}

// VerifyDirectModelResponse returns all verified reports with the response's
// signer. Shared signing keys cannot identify the individual serving instance.
func VerifyDirectModelResponse(request, response []byte, sig CompletionSignature, attestations []VerifiedAttestation) ([]VerifiedAttestation, error) {
	if sig.Kind != "provider_tee" {
		return nil, failure("signature.kind_mismatch", nil)
	}
	matches, err := FindModelAttestationsForSignature(attestations, sig)
	if err != nil {
		return nil, failure("signature.signer_mismatch", nil)
	}
	if err := VerifyModelResponse(request, response, sig, matches[0]); err != nil {
		return nil, err
	}
	return matches, nil
}
