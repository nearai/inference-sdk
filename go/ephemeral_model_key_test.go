package nearai

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
)

func TestEphemeralModelKeyBinding(t *testing.T) {
	payload, err := os.ReadFile("../test-fixtures/ephemeral-model-key.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Model, Signer, Nonce string
		ReportData           string `json:"report_data"`
	}
	if err := json.Unmarshal(payload, &fixture); err != nil {
		t.Fatal(err)
	}
	signer, err := hex.DecodeString(fixture.Signer)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := hex.DecodeString(fixture.ReportData)
	if err != nil {
		t.Fatal(err)
	}

	got := ephemeralModelBinding(signer, fixture.Model)
	if !bytes.Equal(got[:], expected[:32]) {
		t.Fatal("report does not match the proxy binding")
	}
	if got == ephemeralModelBinding(signer, "different-model") ||
		got == ephemeralModelBinding(bytes.Repeat([]byte{0x11}, 32), fixture.Model) ||
		bytes.Equal(got[:], signer) {
		t.Fatal("unexpected binding match")
	}
}

func TestEphemeralModeRequiresGatewayV4WithEd25519(t *testing.T) {
	for _, options := range []InferenceOptions{
		{E2EE: true, E2EEVersion: E2EEVersion3, ModelKeyMode: "ephemeral"},
		{SigningAlgo: ECDSA, E2EE: true, E2EEVersion: E2EEVersion4, ModelKeyMode: "ephemeral"},
		{E2EEVersion: E2EEVersion4, ModelKeyMode: "ephemeral"},
	} {
		if _, err := NewInferenceClient(options); err == nil {
			t.Fatal("invalid ephemeral configuration was accepted")
		}
	}
}

func TestFetchAndVerifyEphemeralModelAttestation(t *testing.T) {
	const model = "canonical/model"
	cloud := newFakeCloud(t)
	server := httptest.NewServer(cloud)
	defer server.Close()
	ctx := context.Background()
	client, err := NewAttestationClient(ClientOptions{APIKey: "test", BaseURL: server.URL + "/v1"})
	if err != nil {
		t.Fatal(err)
	}

	fetched, err := client.FetchModelAttestations(ctx, model, FetchOptions{
		SigningAlgo: Ed25519,
		KeyMode:     "ephemeral",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(fetched.Attestations) != 1 {
		t.Fatalf("got %d reports", len(fetched.Attestations))
	}

	report, binding := fetched.Attestations[0], fetched.ClientBinding
	options := VerificationOptions{QuoteVerifier: fakeQuote}
	if _, err := VerifyModelAttestation(ctx, report, binding, options); err != nil {
		t.Fatal(err)
	}

	report.ModelName = "another/model"
	binding.ModelName = report.ModelName
	_, err = VerifyModelAttestation(ctx, report, binding, options)
	requireCode(t, err, "binding.report_data_mismatch")
}

func TestCreateChatCompletionSurfacesStaleKeyAndReattestsOnCallerRetry(t *testing.T) {
	cloud := newFakeCloud(t)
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
		submitted.Add(1)
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":{"code":"stale_model_key"}}`))
	})
	client, _ := fakeClient(t, handler, func(o *InferenceOptions) {
		o.E2EE = true
		o.E2EEVersion = 0
		o.ModelKeyMode = "ephemeral"
	})

	for attempt := int32(1); attempt <= 2; attempt++ {
		_, err := client.CreateChatCompletion(context.Background(), chatRequest())

		requireCode(t, err, "api.stale_model_key")
		var sdkErr *Error
		if !errors.As(err, &sdkErr) || sdkErr.Retryable ||
			sdkErr.Details["provider_error_code"] != "stale_model_key" {
			t.Fatalf("unexpected stale-key error: %v", err)
		}
		if submitted.Load() != attempt || cloud.modelReports.Load() != attempt {
			t.Fatal("expected one attestation and one dispatch per caller request")
		}
	}
}
