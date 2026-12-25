package nearai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"testing"
)

func TestGatewaySharedSignerReportsSurviveResponseAndCache(t *testing.T) {
	for _, tc := range []struct {
		algo                 SigningAlgo
		encrypted, streaming bool
	}{
		{Ed25519, false, false},
		{Ed25519, true, true},
		{ECDSA, false, true},
		{ECDSA, true, false},
	} {
		t.Run(fmt.Sprintf("%s/encrypted=%t/streaming=%t", tc.algo, tc.encrypted, tc.streaming), func(t *testing.T) {
			f := newFakeCloud(t)
			if tc.algo == ECDSA {
				f.useECDSA()
			}
			f.encrypt, f.stream = tc.encrypted, tc.streaming
			f.onlyLastModelKey = tc.encrypted
			f.tee, f.sharedModel, f.extraModel = true, true, true
			var deployments []string
			client, _ := fakeClient(t, f, func(o *InferenceOptions) {
				o.SigningAlgo, o.E2EE = tc.algo, tc.encrypted
				o.ModelVerification.Policy.Deployment = func(_ context.Context, _ string, deployment MeasuredDeployment) error {
					deployments = append(deployments, deployment.AppCompose)
					return nil
				}
			})
			ctx := context.Background()
			before, err := client.VerifyDeployment(ctx, "canonical/model")
			if err != nil {
				t.Fatal(err)
			}
			if len(before.Models) != 3 || len(deployments) != 3 || deployments[0] == deployments[2] || before.Models[0].Signer == before.Models[1].Signer {
				t.Fatalf("expected three verified reports with two keys and distinct deployments: %#v %v", before.Models, deployments)
			}
			expected := []VerifiedAttestation{before.Models[0], before.Models[2]}
			response := openChat(t, client, tc.streaming)
			visible, err := io.ReadAll(response.Body)
			response.Body.Close()
			if err != nil || !bytes.Contains(visible, []byte("answer")) {
				t.Fatalf("plaintext response = %s, error = %v", visible, err)
			}
			refreshed, err := client.VerifyDeployment(ctx, "canonical/model", VerifyOptions{ForceRefresh: true})
			if err != nil {
				t.Fatal(err)
			}
			if reflect.DeepEqual(refreshed.Models, before.Models) || f.modelReports.Load() != 2 {
				t.Fatal("fixture did not refresh the model evidence")
			}
			first, err := client.VerifyResponse(ctx, "chat-1")
			if err != nil {
				t.Fatal(err)
			}
			if len(first.Attestations) != 2 {
				t.Fatalf("response lost shared-signer reports: %#v", first)
			}
			if !reflect.DeepEqual(first.Attestations, expected) {
				t.Fatal("response did not retain the preflight evidence")
			}
			clear(first.Attestations[0].Report.EventLog) // A caller editing its copy must not change the cached receipt.
			cached, err := client.VerifyResponse(ctx, "chat-1")
			if err != nil {
				t.Fatal(err)
			}
			after, err := client.VerifyDeployment(ctx, "canonical/model")
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(cached.Attestations, expected) || !reflect.DeepEqual(after.Models, refreshed.Models) {
				t.Fatal("cached receipts and current sessions must retain their own preflight evidence")
			}
			if f.attestations.Load() != 4 || f.signatureCalls.Load() != 1 || len(deployments) != 6 {
				t.Fatal("cached verification refetched evidence or reran policy")
			}
		})
	}
}

func TestGatewayStreamReceiptKeepsGatewayEvidenceWithAttestedModels(t *testing.T) {
	f := newFakeCloud(t)
	f.tee, f.sharedModel, f.stream, f.gatewayReceipt = true, true, true, true
	client, _ := fakeClient(t, f, nil)
	ctx := context.Background()
	preflight, err := client.VerifyDeployment(ctx, "canonical/model")
	if err != nil || len(preflight.Models) != 2 {
		t.Fatalf("model preflight: %#v %v", preflight, err)
	}
	response := openChat(t, client, true)
	_, err = io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := client.VerifyResponse(ctx, "chat-1")
	if err != nil {
		t.Fatal(err)
	}
	if receipt.SignatureKind != "gateway" || len(receipt.Attestations) != 0 || !reflect.DeepEqual(receipt.Attestation, preflight.Gateway) {
		t.Fatalf("gateway receipt did not retain gateway-only evidence: %#v", receipt)
	}
}

func TestGatewayRejectsUnacceptedSharedSignerReportBeforeChat(t *testing.T) {
	for _, tc := range []struct {
		fault, code string
		policies    int
	}{
		{"debug", "policy.debug_enabled", 1},
		{"quote", "quote.verification_failed", 1},
		{"policy", "policy.deployment_rejected", 2},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			f := newFakeCloud(t)
			f.tee, f.sharedModel = true, true
			f.badSharedModel = tc.fault == "debug"
			var checked, policies int
			rejection := errors.New("second report rejected")
			client, _ := fakeClient(t, f, func(o *InferenceOptions) {
				o.ModelVerification.CPU.Intel = func(ctx context.Context, raw string) (QuoteVerificationResult, error) {
					checked++
					if checked == 2 && tc.fault == "quote" {
						return QuoteVerificationResult{}, rejection
					}
					return fakeQuote(ctx, raw)
				}
				o.ModelVerification.Policy.Deployment = func(_ context.Context, model string, d MeasuredDeployment) error {
					policies++
					if model != "canonical/model" {
						t.Errorf("policy saw model %q", model)
					}
					if d.AppCompose != f.a.AppCompose {
						return rejection
					}
					return nil
				}
			})
			_, err := client.Chat.Completions.New(t.Context(), typedChatRequest())
			requireCode(t, err, tc.code)
			var sdk *Error
			if !errors.As(err, &sdk) || sdk.PartialResult == nil {
				t.Fatal("missing verified evidence")
			}
			partial := sdk.PartialResult
			if partial.Gateway == nil || len(partial.Models) != 1 || partial.Models[0].InstanceID != "instance-0" || partial.GoldenMeasurements != nil {
				t.Fatal("expected only Gateway and the first verified model")
			}
			if tc.fault != "debug" && !errors.Is(err, rejection) {
				t.Fatal("lost rejection cause")
			}
			data, e := json.Marshal(sdk)
			if e != nil || bytes.Contains(data, []byte("PartialResult")) || bytes.Contains(data, []byte("IntelQuote")) {
				t.Fatal("serialized error included attestation evidence", e)
			}
			if checked != 2 || policies != tc.policies || f.attestations.Load() != 2 || f.modelReports.Load() != 1 || f.metadata.Load() != 1 || f.chats.Load() != 0 || f.signatureCalls.Load() != 0 {
				t.Fatalf("unexpected preflight or dispatch counts: %d checks, %d policies", checked, policies)
			}
		})
	}
}

func TestGatewayReceiptRejectsDifferentPreflightVerifiedKey(t *testing.T) {
	f := newFakeCloud(t)
	f.tee, f.extraModel = true, true
	client, _ := fakeClient(t, f, nil)
	ctx := context.Background()
	verified, err := client.VerifyDeployment(ctx, "canonical/model")
	if err != nil {
		t.Fatal(err)
	}
	if len(verified.Models) != 2 || verified.Models[0].Signer == f.a.Signer || verified.Models[1].Signer != f.a.Signer {
		t.Fatal("fixture must select a key different from the response signer")
	}
	if _, err = client.Chat.Completions.New(ctx, typedChatRequest()); err != nil {
		t.Fatal(err)
	}
	_, err = client.VerifyResponse(ctx, "chat-1")
	requireCode(t, err, "signature.signer_mismatch")
}
