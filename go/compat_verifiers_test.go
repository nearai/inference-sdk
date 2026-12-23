package nearai

import (
	"context"
	"testing"
)

func TestLegacyVerifierFactories(t *testing.T) {
	var intel QuoteVerifier = CreateTDXQuoteVerifier("")
	_, err := intel(t.Context(), "ff")
	requireCode(t, err, "quote.verification_failed")

	var nvidia GPUEvidenceVerifier = CreateGPUEvidenceVerifier(GPUVerifierOptions{})
	requireCode(t, nvidia(t.Context(), "invalid"), "gpu.payload_invalid")
}

func TestLegacyGatewayQuoteVerifier(t *testing.T) {
	for _, tc := range []struct {
		name      string
		intel     IntelCPUVerifier
		wantCalls int
	}{
		{"fallback", nil, 1},
		{"prefer CPU.Intel", fakeQuote, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client, _ := fakeClient(t, newFakeCloud(t), func(o *InferenceOptions) {
				o.GatewayVerification = GatewayVerificationOptions{
					CPU: CPUVerifiers{Intel: tc.intel},
					QuoteVerifier: func(ctx context.Context, raw string) (QuoteVerificationResult, error) {
						calls++
						return fakeQuote(ctx, raw)
					},
				}
			})
			if _, err := client.VerifyDeployment(t.Context(), "canonical/model"); err != nil {
				t.Fatal(err)
			}
			if calls != tc.wantCalls {
				t.Fatalf("Gateway QuoteVerifier called %d times, want %d", calls, tc.wantCalls)
			}
		})
	}
}

func TestLegacyVerifiersAreFallbacksPerVendor(t *testing.T) {
	a, q, _ := attestationFixture(t, Ed25519)
	payload := `{"nonce":"` + a.Nonce + `"}`
	a.NvidiaPayload = &payload
	binding := ClientBinding{Nonce: a.Nonce}
	intel := fixedQuote(q)
	nvidia := func(context.Context, string) error { return nil }
	for _, tc := range []struct {
		name                           string
		intel                          IntelCPUVerifier
		nvidia                         NVIDIAGPUVerifier
		wantLegacyIntel, wantLegacyGPU int
	}{
		{"legacy only", nil, nil, 1, 1},
		{"override Intel", intel, nil, 0, 1},
		{"override NVIDIA", nil, nvidia, 1, 0},
		{"override both", intel, nvidia, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			legacyIntel, legacyGPU := 0, 0
			opts := VerificationOptions{
				CPU: CPUVerifiers{Intel: tc.intel},
				GPU: GPUVerifiers{NVIDIA: tc.nvidia},
				QuoteVerifier: func(context.Context, string) (QuoteVerificationResult, error) {
					legacyIntel++
					return q, nil
				},
				GPUVerifier: func(context.Context, string) error {
					legacyGPU++
					return nil
				},
			}
			verified, err := VerifyModelAttestation(t.Context(), a, binding, opts)
			if err != nil || verified.GPUEvidence != "verified" {
				t.Fatalf("verification failed: %v", err)
			}
			if legacyIntel != tc.wantLegacyIntel || legacyGPU != tc.wantLegacyGPU {
				t.Fatalf("unexpected legacy calls: Intel %d, NVIDIA %d", legacyIntel, legacyGPU)
			}
		})
	}
}

func TestLegacyVerifiersConflictWithCollateral(t *testing.T) {
	a, q, _ := attestationFixture(t, Ed25519)
	for _, opts := range []VerificationOptions{
		{QuoteVerifier: fixedQuote(q)},
		{GPUVerifier: func(context.Context, string) error { return nil }},
	} {
		opts.Collateral = &ModelCollateral{CPU: localFixtureQuote{q}}
		_, err := VerifyModelAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, opts)
		requireCode(t, err, "input.invalid")
	}
}
