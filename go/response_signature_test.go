package nearai

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
		Request, Response    string
		Signatures           []CompletionSignature
		InvalidModelRequests []struct{ Request, Reason string }
		SignerCases          []struct {
			Name, Target, Code string
			Ed25519, ECDSA     SigningIdentity
		}
		ECDSARecoveryBytes []struct {
			Value        byte
			EquivalentTo *byte
		}
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, sig := range vectors.Signatures {
		kind, algo := sig.Kind, sig.Signer.SigningAlgo
		t.Run(kind+"/"+string(algo), func(t *testing.T) {
			request, response := []byte(vectors.Request), []byte(vectors.Response)

			evidence := VerifiedAttestation{Signer: sig.Signer}
			verify := func(req, res []byte, s CompletionSignature, a VerifiedAttestation) error {
				return VerifyModelResponse(req, res, s, a)
			}
			if kind == "gateway" {
				verify = func(req, res []byte, s CompletionSignature, a VerifiedAttestation) error {
					return VerifyGatewayResponse(req, res, s, a)
				}
			}
			if e := verify(request, response, sig, evidence); e != nil {
				t.Fatal(e)
			}
			normalized := sig
			normalized.Signer.SigningAddress = "0X" + strings.ToUpper(strings.TrimPrefix(sig.Signer.SigningAddress, "0x"))
			normalized.Signature = "0X" + strings.ToUpper(sig.Signature)
			if err := verify(request, response, normalized, evidence); err != nil {
				t.Fatal(err)
			}
			if kind == "provider_tee" {
				for _, invalid := range vectors.InvalidModelRequests {
					err := verify([]byte(invalid.Request), response, sig, evidence)
					requireCode(t, err, "signature.payload_mismatch")
					var failure *Error
					if !errors.As(err, &failure) || failure.Details["source"] != "request_model" || failure.Details["reason"] != invalid.Reason {
						t.Fatalf("request %q: got %#v, want reason %s", invalid.Request, failure, invalid.Reason)
					}
				}
			}
			for _, scenario := range vectors.SignerCases {
				t.Run(scenario.Name, func(t *testing.T) {
					replacement := scenario.Ed25519
					if algo == ECDSA {
						replacement = scenario.ECDSA
					}
					receipt, attested := sig, evidence
					switch scenario.Target {
					case "receipt":
						receipt.Signer = replacement
					case "attestation":
						attested.Signer = replacement
					default:
						t.Fatalf("unknown signer target %q", scenario.Target)
					}
					requireCode(t, verify(request, response, receipt, attested), scenario.Code)
				})
			}
			if algo == ECDSA {
				raw, err := hex.DecodeString(sig.Signature)
				if err != nil {
					t.Fatal(err)
				}
				original := raw[64]
				for _, variant := range vectors.ECDSARecoveryBytes {
					t.Run(fmt.Sprintf("recovery byte %d", variant.Value), func(t *testing.T) {
						raw[64] = variant.Value
						changed := sig
						changed.Signature = hex.EncodeToString(raw)
						err := verify(request, response, changed, evidence)
						if variant.EquivalentTo == nil || *variant.EquivalentTo != original {
							requireCode(t, err, "signature.invalid")
						} else if err != nil {
							t.Fatal(err)
						}
					})
				}
			}
			requireCode(t, verify(request, append(response, ' '), sig, evidence), "signature.payload_mismatch")
			requireCode(t, verify(append(request, ' '), response, sig, evidence), "signature.payload_mismatch")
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
					requireCode(t, verify(request, response, mutated, evidence), scenario.code)
				})
			}
		})
	}
}
