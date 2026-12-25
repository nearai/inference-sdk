package nearai

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"testing/synctest"
	"time"
)

func TestGatewayDeploymentPolicyStopsBeforeModelRequests(t *testing.T) {
	f := newFakeCloud(t)
	rejection := errors.New("unapproved gateway")
	client, _ := fakeClient(t, f, func(o *InferenceOptions) {
		o.GatewayVerification.Policy.Deployment = func(context.Context, string, MeasuredDeployment) error {
			return rejection
		}
	})
	_, err := client.Chat.Completions.New(t.Context(), typedChatRequest())
	if requireCode(t, err, "policy.deployment_rejected").PartialResult != nil {
		t.Fatal("a rejected Gateway cannot provide verified evidence")
	}
	if !errors.Is(err, rejection) || f.metadata.Load() != 0 || f.modelReports.Load() != 0 || f.chats.Load() != 0 {
		t.Fatalf("gateway rejection did not stop deployment verification: %v", err)
	}
}

func TestModelDeploymentPolicyRequiresVerifiedEvidence(t *testing.T) {
	for _, tc := range []struct {
		name string
		tee  bool
		code string
	}{
		{"no model evidence", false, "policy.model_attestation_required"},
		{"missing required GPU", true, "policy.gpu_evidence_required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeCloud(t)
			f.tee = tc.tee
			client, _ := fakeClient(t, f, func(o *InferenceOptions) {
				o.ModelVerification.Policy.RequireGPUEvidence = tc.tee
				o.ModelVerification.Policy.Deployment = func(context.Context, string, MeasuredDeployment) error {
					t.Error("policy received an unverified deployment")
					return nil
				}
			})
			_, err := client.VerifyDeployment(t.Context(), "canonical/model")
			requireCode(t, err, tc.code)
		})
	}
}

func TestClientDeploymentPoliciesReceiveManagerEvidence(t *testing.T) {
	f := newFakeCloud(t)
	f.tee = true
	fixture := loadManagerFixture(t)
	f.a.ComposeManagerAttestation = &ComposeManagerAttestation{Actions: fixture.Actions, ActionsHash: fixture.ActionsHash, EventLog: f.a.EventLog}
	var calls []string
	client, _ := fakeClient(t, f, func(opts *InferenceOptions) {
		opts.GatewayVerification.Policy.Deployment = func(_ context.Context, model string, d MeasuredDeployment) error {
			if model != "" || d.AppCompose != f.a.AppCompose || d.ComposeManager != nil {
				t.Error("unexpected Gateway policy input")
			}
			calls = append(calls, "gateway")
			return nil
		}
		opts.ModelVerification.Policy.Deployment = func(_ context.Context, model string, d MeasuredDeployment) error {
			if d.ComposeManager == nil || !reflect.DeepEqual(d.ComposeManager.Actions, fixture.Actions) {
				t.Error("model policy did not receive authenticated manager actions")
			} else {
				d.ComposeManager.Actions = nil
			}
			calls = append(calls, model)
			return nil
		}
	})
	result, err := client.VerifyDeployment(context.Background(), "canonical/model")
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Models) != 1 || result.Models[0].Deployment.ComposeManager == nil {
		t.Fatal("missing verified manager evidence")
	}
	if !reflect.DeepEqual(result.Models[0].Deployment.ComposeManager.Actions, fixture.Actions) {
		t.Fatal("policy changed the authenticated manager actions")
	}
	if _, err := client.Chat.Completions.New(context.Background(), typedChatRequest()); err != nil {
		t.Fatal(err)
	}
	receipt, err := client.VerifyResponse(context.Background(), "chat-1")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(receipt.Attestations, result.Models) {
		t.Fatal("receipt did not retain the verified manager evidence")
	}
	if !reflect.DeepEqual(calls, []string{"gateway", "canonical/model"}) {
		t.Fatal("wrong policy order or cached policy repeated", calls)
	}
}

func TestChatRequiresValidModelEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, code                                   string
		encrypted, requireGPU, badModel, emptyModels bool
	}{
		{name: "E2EE", encrypted: true, code: "policy.model_attestation_required"},
		{name: "model policy", requireGPU: true, code: "policy.model_attestation_required"},
		{name: "invalid second model", badModel: true, code: "binding.model_public_key_mismatch"},
		{name: "empty model reports", emptyModels: true, code: "policy.model_attestation_required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeCloud(t)
			f.tee = tc.badModel || tc.emptyModels
			f.badModel, f.emptyModels = tc.badModel, tc.emptyModels
			c, _ := fakeClient(t, f, func(o *InferenceOptions) {
				o.E2EE = tc.encrypted
				o.ModelVerification.Policy.RequireGPUEvidence = tc.requireGPU
			})
			_, err := c.Chat.Completions.New(t.Context(), typedChatRequest())
			requireCode(t, err, tc.code)
			if f.chats.Load() != 0 {
				t.Fatalf("sent %d Chat requests after rejected evidence", f.chats.Load())
			}
		})
	}
}

func TestSharedVerificationCancellation(t *testing.T) {
	f := newFakeCloud(t)
	release := make(chan struct{})
	f.slow = release
	c, _ := fakeClient(t, f, nil)
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, e := c.VerifyDeployment(ctx, "canonical/model"); first <- e }()
	deadline := time.Now().Add(time.Second)
	for f.attestations.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	second := make(chan error, 1)
	go func() { _, e := c.VerifyDeployment(context.Background(), "canonical/model"); second <- e }()
	cancel()
	if e := <-first; e != context.Canceled {
		t.Fatal(e)
	}
	close(release)
	if e := <-second; e != nil {
		t.Fatal(e)
	}
	if f.attestations.Load() != 1 {
		t.Fatal("duplicate verification")
	}
}

func TestRefreshCachedModelAttestation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const model = "canonical/model"
		f := newFakeCloud(t)
		f.tee, f.sharedModel = true, true
		c, err := NewInferenceClient(f.options())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		verified := func(result AttestationVerificationResult, err error) []VerifiedAttestation {
			t.Helper()
			if err != nil {
				t.Error(err)
			}
			return result.Models
		}

		original := verified(c.VerifyDeployment(t.Context(), model))
		other := verified(c.VerifyDeployment(t.Context(), "other/model"))
		release := make(chan struct{})
		f.slow = release
		refresh := VerifyOptions{ForceRefresh: true}
		results := make(chan []VerifiedAttestation, 2)
		for range 2 {
			go func() {
				results <- verified(c.VerifyDeployment(t.Context(), model, refresh))
			}()
		}
		synctest.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		cached := verified(c.VerifyDeployment(ctx, model))
		close(release)
		fresh, joined := <-results, <-results
		if !reflect.DeepEqual(cached, original) || reflect.DeepEqual(fresh, original) || !reflect.DeepEqual(joined, fresh) {
			t.Fatal("ordinary callers should see the original reports and both refreshes should see the new reports")
		}
		if !reflect.DeepEqual(verified(c.VerifyDeployment(t.Context(), model)), fresh) ||
			!reflect.DeepEqual(verified(c.VerifyDeployment(t.Context(), "other/model")), other) || f.modelReports.Load() != 3 {
			t.Fatal("refresh did not replace only the selected model's reports")
		}

		f.badSharedModel = true
		if _, err := c.VerifyDeployment(t.Context(), model, refresh); err == nil {
			t.Fatal("refresh accepted a rejected quote")
		}
		if !reflect.DeepEqual(verified(c.VerifyDeployment(t.Context(), model)), fresh) {
			t.Fatal("failed refresh lost the last verified reports")
		}
		f.badSharedModel = false
		retried := verified(c.VerifyDeployment(t.Context(), model, refresh))
		if reflect.DeepEqual(retried, fresh) || f.modelReports.Load() != 5 {
			t.Fatal("retry did not verify fresh reports")
		}
	})
}

func TestZeroTTLAndResponseExpiry(t *testing.T) {
	f := newFakeCloud(t)
	zero := time.Duration(0)
	c, _ := fakeClient(t, f, func(o *InferenceOptions) { o.AttestationTTL = &zero; o.ResponseTTL = &zero })
	for i := 0; i < 2; i++ {
		if _, e := c.VerifyDeployment(context.Background(), "canonical/model"); e != nil {
			t.Fatal(e)
		}
	}
	if f.attestations.Load() != 2 {
		t.Fatal("zero TTL cached")
	}
	if _, e := c.Chat.Completions.New(context.Background(), typedChatRequest()); e != nil {
		t.Fatal(e)
	}
	if len(c.responses) != 0 {
		t.Fatal("zero response TTL retained receipt bytes")
	}
	_, e := c.VerifyResponse(context.Background(), "chat-1")
	requireCode(t, e, "api.completion_not_found")
}
