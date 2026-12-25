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

type signatureVectors struct {
	Request, Response    string
	Signatures           []CompletionSignature
	InvalidModelRequests []struct{ Request, Reason string }
	ModelRequestBytes    []struct{ Name, Hex, Source, Reason string }
	SignerCases          []struct {
		Name, Target, Code string
		Ed25519, ECDSA     SigningIdentity
	}
	ECDSARecoveryBytes []struct {
		Value        byte
		EquivalentTo *byte
	}
}

func requirePayloadMismatch(t *testing.T, err error, source, reason string) {
	t.Helper()
	requireCode(t, err, "signature.payload_mismatch")
	var failure *Error
	if !errors.As(err, &failure) || failure.Details["source"] != source || failure.Details["reason"] != reason {
		t.Fatalf("got %#v, want %s/%s", failure, source, reason)
	}
}

func TestSignaturesBindExactBytesAndKind(t *testing.T) {
	raw, err := os.ReadFile("../test-fixtures/response-signatures.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors signatureVectors
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	t.Run("different signed model", func(t *testing.T) {
		cloud := newFakeCloud(t)
		cloud.useECDSA()
		request, response := []byte(`{"model":"alias"}`), []byte(vectors.Response)
		// The fixture signs canonical/model with the hashes of these exact bytes.
		sig := cloud.completionSignature(request, response, true)
		err := VerifyModelResponse(request, response, sig, VerifiedAttestation{Signer: cloud.a.Signer})
		requirePayloadMismatch(t, err, "signed_payload", "text_mismatch")
	})
	for _, sig := range vectors.Signatures {
		kind, algo := sig.Kind, sig.Signer.SigningAlgo
		t.Run(kind+"/"+string(algo), func(t *testing.T) {
			vectors.checkSignature(t, sig)
		})
	}
}

func (vectors *signatureVectors) checkSignature(t *testing.T, sig CompletionSignature) {
	kind, algo := sig.Kind, sig.Signer.SigningAlgo
	request, response := []byte(vectors.Request), []byte(vectors.Response)

	evidence := VerifiedAttestation{Signer: sig.Signer}
	verify := func(request, response []byte, signature CompletionSignature, attestation VerifiedAttestation) error {
		if kind == "provider_tee" {
			return VerifyModelResponse(request, response, signature, attestation)
		}
		return VerifyGatewayResponse(request, response, signature, attestation)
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
		for _, tc := range vectors.ModelRequestBytes {
			t.Run(tc.Name, func(t *testing.T) {
				raw, err := hex.DecodeString(tc.Hex)
				if err != nil {
					t.Fatal(err)
				}
				err = verify(raw, response, sig, evidence)
				requirePayloadMismatch(t, err, tc.Source, tc.Reason)
			})
		}
		for _, invalid := range vectors.InvalidModelRequests {
			t.Run(invalid.Request, func(t *testing.T) {
				err := verify([]byte(invalid.Request), response, sig, evidence)
				requirePayloadMismatch(t, err, "request_model", invalid.Reason)
			})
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

	t.Run("kind precedes malformed request", func(t *testing.T) {
		changed := sig
		if kind == "gateway" {
			changed.Kind = "provider_tee"
		} else {
			changed.Kind = "gateway"
		}
		err := verify(nil, response, changed, evidence)
		requireCode(t, err, "signature.kind_mismatch")
		var failure *Error
		if !errors.As(err, &failure) || failure.Details["expected"] != kind || failure.Details["actual"] != changed.Kind {
			t.Fatalf("wrong kind details: %#v", failure)
		}
	})
	changed := sig
	changed.SignedText += "x"
	requireCode(t, verify(request, response, changed, evidence), "signature.payload_mismatch")
	raw, err := hex.DecodeString(sig.Signature)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] ^= 1
	for _, scenario := range []struct{ name, signature, code string }{
		{"malformed hex", "gg", "signature.format_invalid"},
		{"short signature", "00", "signature.format_invalid"},
		{"signature", hex.EncodeToString(raw), "signature.invalid"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			changed := sig
			changed.Signature = scenario.signature
			requireCode(t, verify(request, response, changed, evidence), scenario.code)
		})
	}
}
