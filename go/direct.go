package nearai

import "context"

// DirectInferenceClient provides verified Chat Completions at a direct model endpoint.
type DirectInferenceClient struct {
	*inferenceClient
	Chat ChatService
}

// NewDirectInferenceClient is experimental: no Gateway or direct TLS attestation
// binding. E2EE is opt-in, as with NewInferenceClient.
func NewDirectInferenceClient(o DirectInferenceOptions) (*DirectInferenceClient, error) {
	if o.DisableE2EE {
		o.E2EE = false
	}
	core, err := newInferenceClient(o.InferenceOptions, true)
	if err != nil {
		return nil, err
	}
	return &DirectInferenceClient{inferenceClient: core, Chat: core.chatService()}, nil
}

// VerifyDirectModelAttestations checks every instance, even with shared signers.
// When reports contain TLS fingerprints, the serving report must match the peer.
func VerifyDirectModelAttestations(ctx context.Context, fetched FetchedModelAttestations, o VerificationOptions) (VerifiedDirectModelAttestations, error) {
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
	out.ServingAttestation = cloneAttestation(out.ServingAttestation)
	return out, nil
}

// VerifyDirectModelResponse returns all verified reports with the response's
// signer. Shared signing keys cannot identify the individual serving instance.
func VerifyDirectModelResponse(id string, request, response []byte, sig CompletionSignature, attestations []VerifiedAttestation) (VerifiedCompletionResult, error) {
	var matches []VerifiedAttestation
	if sig.Kind != "provider_tee" {
		return VerifiedCompletionResult{}, failure("signature.kind_mismatch", nil)
	}
	for _, a := range attestations {
		if a.Signer.SigningAlgo == sig.Signer.SigningAlgo && sameHex(a.Signer.SigningAddress, sig.Signer.SigningAddress) {
			matches = append(matches, a)
		}
	}
	if len(matches) == 0 {
		return VerifiedCompletionResult{}, failure("signature.signer_mismatch", nil)
	}
	if e := VerifyModelResponse(request, response, sig, matches[0]); e != nil {
		return VerifiedCompletionResult{}, e
	}
	return VerifiedCompletionResult{
		ID:            id,
		CompletionID:  id,
		SignatureKind: sig.Kind,
		Signature:     sig,
		Attestations:  cloneResult(AttestationVerificationResult{Models: matches}).Models,
	}, nil
}
