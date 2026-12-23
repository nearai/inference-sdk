package nearai

import (
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"
)

func TestLegacyJSONMethodsRejectStreaming(t *testing.T) {
	c, _ := fakeClient(t, newFakeCloud(t), nil)
	for _, send := range []func(context.Context, any) (json.RawMessage, error){c.CreateResponse, c.CreateMessage} {
		_, err := send(context.Background(), map[string]any{"model": "canonical/model", "stream": true})
		requireCode(t, err, "api.invalid_input")
	}
}

func TestLegacyChatStaleKeyAndCallerRetry(t *testing.T) {
	for _, algo := range []SigningAlgo{Ed25519, ECDSA} {
		t.Run(string(algo), func(t *testing.T) { testLegacyStaleModelKey(t, algo) })
	}
}

func testLegacyStaleModelKey(t *testing.T, algo SigningAlgo) {
	cloud := newFakeCloud(t)
	if algo == ECDSA {
		cloud.useECDSA()
	}
	cloud.tee = true
	var submitted atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			cloud.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("X-Key-Mode") != "ephemeral" {
			t.Error("missing ephemeral key mode")
		}
		if r.Header.Get("X-Signing-Algo") != string(algo) || r.Header.Get("X-Model-Pub-Key") != cloud.a.SigningPublicKey {
			t.Error("incorrect signing algorithm or model pin")
		}
		submitted.Add(1)
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":{"code":"stale_model_key"}}`))
	})
	client, _ := fakeClient(t, handler, func(o *InferenceOptions) {
		o.E2EE = true
		o.E2EEVersion = 0
		o.ModelKeyMode = "ephemeral"
		o.SigningAlgo = algo
	})

	for attempt := int32(1); attempt <= 2; attempt++ {
		_, err := client.CreateChatCompletion(context.Background(), chatRequest())

		sdkErr := requireCode(t, err, "api.stale_model_key")
		if sdkErr.Retryable ||
			sdkErr.Details["provider_error_code"] != "stale_model_key" {
			t.Fatalf("unexpected stale-key error: %v", err)
		}
		if submitted.Load() != attempt || cloud.modelReports.Load() != attempt {
			t.Fatal("expected one attestation and one dispatch per caller request")
		}
	}
}
