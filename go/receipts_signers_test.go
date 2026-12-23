package nearai

import (
	"strings"
	"testing"
)

func TestFindModelAttestationsForSignature(t *testing.T) {
	for _, algo := range []SigningAlgo{Ed25519, ECDSA} {
		t.Run(string(algo), func(t *testing.T) {
			length, otherLength, otherAlgo := 32, 20, ECDSA
			if algo == ECDSA {
				length, otherLength, otherAlgo = 20, 32, Ed25519
			}
			signer := SigningIdentity{SigningAlgo: algo, SigningAddress: strings.Repeat("ab", length)}
			items := []VerifiedAttestation{
				{Signer: SigningIdentity{SigningAlgo: algo, SigningAddress: strings.Repeat("cd", length)}, InstanceID: "other-key"},
				{Signer: signer, InstanceID: "first", AdvisoryIDs: []string{"original"}, Deployment: MeasuredDeployment{AppCompose: "first-compose"}},
				{Signer: SigningIdentity{SigningAlgo: algo, SigningAddress: "0X" + strings.Repeat("AB", length)}, InstanceID: "second", Deployment: MeasuredDeployment{AppCompose: "second-compose"}},
			}
			items = append(items, items[2])
			sig := CompletionSignature{Kind: "provider_tee", Signer: signer}
			matchingAttestations, err := FindModelAttestationsForSignature(items, sig)
			if err != nil || len(matchingAttestations) != 3 || matchingAttestations[0].InstanceID != "first" || matchingAttestations[1].InstanceID != "second" || matchingAttestations[2].InstanceID != "second" {
				t.Fatalf("shared-signer reports and duplicates: %#v %v", matchingAttestations, err)
			}
			one, err := FindModelAttestationsForSignature(items[1:2], sig)
			if err != nil || len(one) != 1 {
				t.Fatalf("single match: %v", err)
			}
			_, err = FindModelAttestationsForSignature(nil, sig)
			requireCode(t, err, "api.model_attestation_signer_not_found")
			for _, tc := range []struct {
				name string
				sig  CompletionSignature
				code string
			}{
				{"wrong kind", CompletionSignature{Kind: "gateway", Signer: signer}, "api.invalid_input"},
				{"missing algorithm", CompletionSignature{Kind: "provider_tee", Signer: SigningIdentity{SigningAddress: signer.SigningAddress}}, "api.invalid_input"},
				{"wrong length for algorithm", CompletionSignature{Kind: "provider_tee", Signer: SigningIdentity{SigningAlgo: otherAlgo, SigningAddress: signer.SigningAddress}}, "api.invalid_input"},
				{"missing signer", CompletionSignature{Kind: "provider_tee", Signer: SigningIdentity{SigningAlgo: algo, SigningAddress: strings.Repeat("ef", length)}}, "api.model_attestation_signer_not_found"},
				{"wrong algorithm", CompletionSignature{Kind: "provider_tee", Signer: SigningIdentity{SigningAlgo: otherAlgo, SigningAddress: strings.Repeat("ab", otherLength)}}, "api.model_attestation_signer_not_found"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					_, err := FindModelAttestationsForSignature(items, tc.sig)
					requireCode(t, err, tc.code)
				})
			}
		})
	}
}
