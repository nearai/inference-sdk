package nearai

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/cloudflare/circl/hpke"
)

func TestRejectedGatewayDoesNotFetchModelReports(t *testing.T) {
	fixture := newFakeCloud(t)
	fixture.tee = true
	client, _ := fakeClient(t, fixture, func(options *InferenceOptions) {
		options.GatewayVerification.CPU.Intel = func(context.Context, string) (QuoteVerificationResult, error) {
			return QuoteVerificationResult{}, failure("policy.debug_enabled", nil)
		}
	})
	if _, err := client.VerifyDeployment(context.Background(), "canonical/model"); err == nil {
		t.Fatal("expected Gateway verification rejection")
	}
	if fixture.attestations.Load() != 1 || fixture.chats.Load() != 0 {
		t.Fatal("rejected Gateway was used for further requests")
	}
}

func TestGatewayOHTTPVerificationPrecedesAuthenticatedRequests(t *testing.T) {
	pub, _, err := hpke.KEM_X25519_HKDF_SHA256.Scheme().GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	key, err := pub.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	validConfig := append([]byte{1, 0, 32}, key...)
	validConfig = append(validConfig, 0, 4, 0, 1, 0, 1)
	for _, tc := range []struct{ name, code string }{
		{"missing", "ohttp.attestation_required"},
		{"invalid_signature", "ohttp.signature_invalid"},
		{"invalid_config", "ohttp.key_config_invalid"},
		{"valid", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newFakeCloud(t)
			fixture.tee = true
			if tc.name != "missing" {
				config := validConfig
				if tc.name == "invalid_config" {
					config = []byte("invalid")
				}
				fixture.ohttp = &OHTTPAttestation{
					SigningAlgo: Ed25519,
					SigningKey:  fixture.a.Signer.SigningAddress,
					KeyConfig:   hex.EncodeToString(config),
					Signature:   hex.EncodeToString(ed25519.Sign(fixture.priv, config)),
				}
				if tc.name == "invalid_signature" {
					fixture.ohttp.Signature = strings.Repeat("00", ed25519.SignatureSize)
				}
			}
			client, _ := fakeClient(t, fixture, func(options *InferenceOptions) {
				options.OHTTP = true
			})
			session, err := client.sessionForRequest(t.Context(), "canonical/model", chatEndpoint)
			if tc.code != "" {
				partial := requireCode(t, err, tc.code).PartialResult
				if partial == nil || partial.Gateway == nil || partial.Gateway.Signer != fixture.a.Signer ||
					partial.VerifiedAt.IsZero() || len(partial.Models) != 0 {
					t.Fatal("expected only the verified Gateway in the partial result")
				}
				if fixture.metadata.Load() != 0 || fixture.attestations.Load() != 1 || fixture.chats.Load() != 0 {
					t.Fatalf("invalid OHTTP evidence allowed authenticated preflight: metadata=%d reports=%d", fixture.metadata.Load(), fixture.attestations.Load())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := session.transport.(*ohttpTransport); !ok {
				t.Fatal("valid OHTTP configuration was not installed")
			}
			for range 2 {
				result, err := client.VerifyDeployment(t.Context(), "canonical/model")
				if err != nil || result.ModelKey == nil || result.ModelKey.PublicKey != fixture.a.SigningPublicKey ||
					!bytes.Equal(result.OHTTPKeyConfig, validConfig) {
					t.Fatalf("client returned incorrect transport or model keys: %v", err)
				}
				// Changes to the returned keys must not affect the cached deployment.
				result.ModelKey.PublicKey = ""
				clear(result.OHTTPKeyConfig)
			}
			if fixture.metadata.Load() != 1 || fixture.attestations.Load() != 2 || len(session.result.Models) != 1 {
				t.Fatal("valid OHTTP evidence did not allow authenticated model verification")
			}
		})
	}
}
