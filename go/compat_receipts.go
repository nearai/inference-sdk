package nearai

// FindModelAttestationForSignature returns the first report matching the response signer.
//
// Deprecated: use FindModelAttestationsForSignature to support shared signers.
func FindModelAttestationForSignature(items []VerifiedAttestation, sig CompletionSignature) (VerifiedAttestation, error) {
	matches, err := matchingModelAttestations(items, sig)
	if err != nil {
		return VerifiedAttestation{}, err
	}
	return cloneAttestation(matches[0]), nil
}
