package nearai

import (
	"bytes"
	"fmt"
)

// FindModelAttestationsForSignature returns every verified report sharing the
// response signer. Use VerifyModelResponse to verify the signature.
func FindModelAttestationsForSignature(items []VerifiedAttestation, sig CompletionSignature) ([]VerifiedAttestation, error) {
	matches, err := matchingModelAttestations(items, sig)
	for i := range matches {
		matches[i] = cloneAttestation(matches[i])
	}
	return matches, err
}

func matchingModelAttestations(items []VerifiedAttestation, sig CompletionSignature) ([]VerifiedAttestation, error) {
	var matches []VerifiedAttestation
	if sig.Kind != "provider_tee" {
		return nil, invalidOption("signature.Kind", "unsupported_value")
	}
	if sig.Signer.SigningAlgo != ECDSA && sig.Signer.SigningAlgo != Ed25519 {
		return nil, invalidOption("signature.Signer.SigningAlgo", "unsupported_value")
	}
	requested, err := apiSigningAddress(sig.Signer, "signature.Signer.SigningAddress")
	if err != nil {
		return nil, err
	}
	for i, a := range items {
		if a.Signer.SigningAlgo != sig.Signer.SigningAlgo {
			continue
		}
		address, err := apiSigningAddress(a.Signer, fmt.Sprintf("attestations[%d].Signer.SigningAddress", i))
		if err != nil {
			return nil, err
		}
		if bytes.Equal(address, requested) {
			matches = append(matches, a)
		}
	}
	if len(matches) == 0 {
		return nil, failure("api.model_attestation_signer_not_found", nil)
	}
	return matches, nil
}
