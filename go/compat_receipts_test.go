package nearai

import (
	"strings"
	"testing"
)

func TestLegacySelectorReturnsFirstReport(t *testing.T) {
	signer := SigningIdentity{SigningAlgo: Ed25519, SigningAddress: strings.Repeat("ab", 32)}
	items := []VerifiedAttestation{{Signer: signer, InstanceID: "first"}, {Signer: signer, InstanceID: "second"}}
	first, err := FindModelAttestationForSignature(items, CompletionSignature{Kind: "provider_tee", Signer: signer})
	if err != nil || first.InstanceID != "first" {
		t.Fatalf("first matching report: %v, %v", first.InstanceID, err)
	}
}
