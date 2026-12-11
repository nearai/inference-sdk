package nearai

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestSignaturesBindExactBytesAndKind(t *testing.T) {
	raw, err := os.ReadFile("../test-fixtures/response-signatures.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Request, Response string
		Signatures        []CompletionSignature
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, sig := range vectors.Signatures {
		kind, algo := sig.Kind, sig.Signer.SigningAlgo
		t.Run(kind+"/"+string(algo), func(t *testing.T) {
			request, response := []byte(vectors.Request), []byte(vectors.Response)

			evidence := VerifiedAttestation{Signer: sig.Signer}
			verify := func(request, response []byte, sig CompletionSignature) error {
				if kind == "provider_tee" {
					return VerifyModelResponse(request, response, sig, evidence)
				}
				return VerifyGatewayResponse(request, response, sig, evidence)
			}
			if e := verify(request, response, sig); e != nil {
				t.Fatal(e)
			}
			normalized := sig
			normalized.Signer.SigningAddress = "0X" + strings.ToUpper(strings.TrimPrefix(sig.Signer.SigningAddress, "0x"))
			normalized.Signature = "0X" + strings.ToUpper(sig.Signature)
			if err := verify(request, response, normalized); err != nil {
				t.Fatal(err)
			}
			if kind == "provider_tee" {
				for _, invalid := range []string{"{", "{}", `{"model":""}`} {
					requireCode(t, verify([]byte(invalid), response, sig), "input.invalid")
				}
			}
			requireCode(t, verify(request, append(response, ' '), sig), "signature.payload_mismatch")
			requireCode(t, verify(append(request, ' '), response, sig), "signature.payload_mismatch")
			for _, scenario := range []struct {
				name, code string
				mutate     func(*CompletionSignature)
			}{
				{"kind", "signature.kind_mismatch", func(s *CompletionSignature) {
					if kind == "gateway" {
						s.Kind = "provider_tee"
					} else {
						s.Kind = "gateway"
					}
				}},
				{"signed text", "signature.payload_mismatch", func(s *CompletionSignature) { s.SignedText += "x" }},
				{"malformed hex", "signature.format_invalid", func(s *CompletionSignature) { s.Signature = "gg" }},
				{"short signature", "signature.format_invalid", func(s *CompletionSignature) { s.Signature = "00" }},
				{"signer", "signature.signer_mismatch", func(s *CompletionSignature) {
					s.Signer.SigningAddress = strings.Repeat("11", len(strings.TrimPrefix(s.Signer.SigningAddress, "0x"))/2)
				}},
				{"algorithm", "signature.signer_mismatch", func(s *CompletionSignature) {
					if s.Signer.SigningAlgo == Ed25519 {
						s.Signer.SigningAlgo = ECDSA
					} else {
						s.Signer.SigningAlgo = Ed25519
					}
				}},
				{"signature", "signature.invalid", func(s *CompletionSignature) {
					raw, err := hex.DecodeString(s.Signature)
					if err != nil {
						t.Fatal(err)
					}
					raw[0] ^= 1
					s.Signature = hex.EncodeToString(raw)
				}},
			} {
				t.Run(scenario.name, func(t *testing.T) {
					mutated := sig
					scenario.mutate(&mutated)
					requireCode(t, verify(request, response, mutated), scenario.code)
				})
			}
		})
	}
}
