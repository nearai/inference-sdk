package nearai

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openai/openai-go/v3"
)

func TestStandaloneReceiptLifecycle(t *testing.T) {
	f := newFakeCloud(t)
	c, _ := fakeClient(t, f, nil)
	o := standaloneTestOptions(c)
	ctx := t.Context()
	_, err := VerifyResponse(ctx, o.Receipt)
	requireCode(t, err, "api.completion_not_found")
	_, err = NewInferenceClient(o)
	requireCode(t, err, "api.invalid_input")
	var result *openai.ChatCompletion
	result, err = NewChatCompletion(ctx, typedChatRequest(), o)
	if err != nil {
		t.Fatal(err)
	}
	if result.ID != "chat-1" {
		t.Fatalf("unexpected completion ID %q", result.ID)
	}
	_, err = NewChatCompletion(ctx, typedChatRequest(), o)
	requireCode(t, err, "api.invalid_input")
	f.unavailable.Store(true)
	_, err = VerifyResponse(ctx, o.Receipt)
	requireCode(t, err, "api.completion_signature_unavailable")
	f.unavailable.Store(false)
	checks := make(chan error, 8)
	for range cap(checks) {
		go func() {
			v, err := VerifyResponse(ctx, o.Receipt)
			if err == nil && v.ID != result.ID {
				err = errors.New("wrong receipt")
			}
			checks <- err
		}()
	}
	for range cap(checks) {
		if err := <-checks; err != nil {
			t.Fatal(err)
		}
	}
	if f.chats.Load() != 1 || f.signatureCalls.Load() != 2 {
		t.Fatal("replayed request or signature lookup")
	}
	_, err = c.VerifyResponse(ctx, result.ID)
	requireCode(t, err, "api.completion_not_found")
}

func TestStandaloneStreamLifecycle(t *testing.T) {
	for _, mode := range []string{"complete", "abort", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			f := newFakeCloud(t)
			f.stream = true
			c, _ := fakeClient(t, f, nil)
			o := standaloneTestOptions(c)
			requestCtx, cancelRequest := context.WithCancel(t.Context())
			defer cancelRequest()
			stream := NewChatCompletionStreaming(requestCtx, typedChatRequest(), o)
			defer stream.Close()
			if !stream.Next() {
				t.Fatal("missing first event", stream.Err())
			}
			id := stream.Current().ID
			if id != "chat-1" {
				t.Fatalf("unexpected stream ID %q", id)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
			defer cancel()
			_, err := VerifyResponse(ctx, o.Receipt)
			if !errors.Is(err, context.DeadlineExceeded) || f.signatureCalls.Load() != 0 {
				t.Fatalf("premature verification: %v", err)
			}
			if mode != "complete" {
				if mode == "abort" {
					stream.Close()
				} else {
					cancelRequest()
				}
				wait, stop := context.WithTimeout(t.Context(), time.Second)
				defer stop()
				_, err = VerifyResponse(wait, o.Receipt)
				requireCode(t, err, "api.transport_failed")
				if f.signatureCalls.Load() != 0 {
					t.Fatal("verified an interrupted response")
				}
				return
			}
			for stream.Next() {
			}
			if err := stream.Err(); err != nil {
				t.Fatal(err)
			}
			checkStandaloneReceipt(t, o, id)
		})
	}
}

func TestDeploymentIsolationAndPartialEvidence(t *testing.T) {
	f := newFakeCloud(t)
	f.tee = true
	c, _ := fakeClient(t, f, nil)
	for range 2 {
		result, err := VerifyDeployment(t.Context(), "canonical/model", c.options)
		if err != nil || len(result.Models) != 1 {
			t.Fatalf("deployment: %v", err)
		}
	}
	if f.modelReports.Load() != 2 || f.chats.Load() != 0 {
		t.Fatal("shared standalone sessions or sent a prompt")
	}
	o := c.options
	o.ModelVerification.Policy.Deployment = func(context.Context, string, MeasuredDeployment) error { return errors.New("rejected") }
	_, err := VerifyDeployment(t.Context(), "canonical/model", o)
	requireCode(t, err, "policy.deployment_rejected")
	var sdk *Error
	if !errors.As(err, &sdk) || sdk.PartialResult == nil || sdk.PartialResult.Gateway == nil || len(sdk.PartialResult.Models) != 0 {
		t.Fatalf("expected only authenticated Gateway evidence: %v", err)
	}
}
