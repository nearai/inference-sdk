package nearai

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestOHTTPAttestation(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	config, err := hex.DecodeString("010020" + strings.Repeat("33", 32) + "000400010001")
	if err != nil {
		t.Fatal(err)
	}
	a := OHTTPAttestation{
		Ed25519,
		hex.EncodeToString(priv.Public().(ed25519.PublicKey)),
		hex.EncodeToString(config),
		hex.EncodeToString(ed25519.Sign(priv, config)),
	}
	signer := SigningIdentity{Ed25519, "0x" + a.SigningKey}
	normalized := a
	normalized.SigningKey = strings.ToUpper(a.SigningKey)
	normalized.KeyConfig = "0X" + strings.ToUpper(a.KeyConfig)
	normalized.Signature = "0x" + a.Signature
	verified, err := VerifyOHTTPKeyConfig(normalized, signer)
	if err != nil || !bytes.Equal(verified, config) {
		t.Fatalf("authenticated config = %x, %v", verified, err)
	}
	for _, scenario := range []struct {
		name, code string
		mutate     func(*OHTTPAttestation, *SigningIdentity)
	}{
		{"config bytes", "ohttp.signature_invalid", func(a *OHTTPAttestation, _ *SigningIdentity) { a.KeyConfig = "02" + a.KeyConfig[2:] }},
		{"signature bytes", "ohttp.signature_invalid", func(a *OHTTPAttestation, _ *SigningIdentity) { a.Signature = strings.Repeat("00", 64) }},
		{"signature length", "ohttp.signature_invalid", func(a *OHTTPAttestation, _ *SigningIdentity) { a.Signature = strings.Repeat("00", 63) }},
		{"signed hex text", "ohttp.signature_invalid", func(a *OHTTPAttestation, _ *SigningIdentity) {
			a.Signature = hex.EncodeToString(ed25519.Sign(priv, []byte(a.KeyConfig)))
		}},
		{"unverified signer", "ohttp.signer_mismatch", func(a *OHTTPAttestation, s *SigningIdentity) {
			a.KeyConfig = "not-hex"
			s.SigningAddress = strings.Repeat("11", 32)
		}},
		{"unsupported signer", "ohttp.signer_mismatch", func(a *OHTTPAttestation, s *SigningIdentity) {
			a.KeyConfig = "not-hex"
			s.SigningAlgo = ECDSA
		}},
		{"unsupported algorithm", "ohttp.signer_mismatch", func(a *OHTTPAttestation, _ *SigningIdentity) { a.SigningAlgo = ECDSA }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			modified, identity := a, signer
			scenario.mutate(&modified, &identity)
			_, err := VerifyOHTTPKeyConfig(modified, identity)
			requireCode(t, err, scenario.code)
		})
	}
	for field, mutate := range map[string]func(*OHTTPAttestation){
		"signingKey": func(a *OHTTPAttestation) { a.SigningKey = "not-hex" },
		"keyConfig":  func(a *OHTTPAttestation) { a.KeyConfig = "not-hex" },
		"signature":  func(a *OHTTPAttestation) { a.Signature = "not-hex" },
	} {
		t.Run(field, func(t *testing.T) {
			modified := a
			mutate(&modified)
			_, err := VerifyOHTTPKeyConfig(modified, signer)
			var sdk *Error
			if !errors.As(err, &sdk) || sdk.Code != "input.invalid" || sdk.Retryable ||
				sdk.Details["reason"] != "invalid_hex" || sdk.Details["field"] != "ohttpAttestation."+field {
				t.Fatalf("unexpected malformed input error: %#v", err)
			}
		})
	}
}
