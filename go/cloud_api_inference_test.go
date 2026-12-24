package nearai

import (
	"testing"

	ant "github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/openai/openai-go/v3/responses"
)

func testPreflightOptions(o InferenceOptions) PreflightOptions {
	return PreflightOptions{
		ClientOptions: o.ClientOptions, MaxRetries: o.MaxRetries, SigningAlgo: o.SigningAlgo,
		E2EE: o.E2EE, E2EEVersion: o.E2EEVersion, ModelKeyMode: o.ModelKeyMode,
		OHTTP: o.OHTTP, DisableTLSBinding: o.DisableTLSBinding,
		GatewayVerification: o.GatewayVerification, ModelVerification: o.ModelVerification,
		GoldenMeasurements: o.GoldenMeasurements,
	}
}

func standaloneTestOptions(t *testing.T, client *InferenceClient) (StandaloneInferenceOptions, VerifyResponseOptions) {
	t.Helper()
	o := testPreflightOptions(client.options)
	deployment, err := VerifyDeployment(t.Context(), "canonical/model", o)
	if err != nil {
		t.Fatal(err)
	}
	return StandaloneInferenceOptions{
		ClientOptions: o.ClientOptions, ModelKey: deployment.ModelKey,
		E2EE: o.E2EE, E2EEVersion: o.E2EEVersion, ModelKeyMode: o.ModelKeyMode, Receipt: new(ResponseReceipt),
	}, VerifyResponseOptions{ClientOptions: o.ClientOptions, Gateway: deployment.Gateway, Models: deployment.Models}
}

func checkStandaloneReceipt(t *testing.T, o StandaloneInferenceOptions, verification VerifyResponseOptions, id string) {
	t.Helper()
	result, err := VerifyResponse(t.Context(), o.Receipt, verification)
	if err != nil || id == "" || result.ID != id {
		t.Fatalf("verify receipt for %q: got %q, %v", id, result.ID, err)
	}
}

func TestStandaloneNativeProviders(t *testing.T) {
	t.Run("responses", func(t *testing.T) {
		client, _ := responsesClient(t, false, nil)
		o, verify := standaloneTestOptions(t, client)
		var result *responses.Response
		result, err := NewResponse(t.Context(), responseParams(), o)
		if err != nil {
			t.Fatal(err)
		}
		checkStandaloneReceipt(t, o, verify, result.ID)
	})
	t.Run("messages", func(t *testing.T) {
		client, _ := messagesClient(t, false, nil)
		o, verify := standaloneTestOptions(t, client)
		var result *ant.Message
		result, err := NewMessage(t.Context(), messageParams(), o)
		if err != nil {
			t.Fatal(err)
		}
		checkStandaloneReceipt(t, o, verify, result.ID)
	})
	t.Run("systemone", func(t *testing.T) {
		client, cloud := systemOneClient(t, true, Ed25519, nil)
		o, verify := standaloneTestOptions(t, client)
		result, err := SystemOne(t.Context(), systemOneRequest(), o)
		if err != nil || result.DecisionID != cloud.id {
			t.Fatalf("decision ID %q, error %v", result.DecisionID, err)
		}
		checkStandaloneReceipt(t, o, verify, result.DecisionID)
	})
}

type providerStream interface {
	Next() bool
	Err() error
	Close() error
}

func consumeProviderStream(t *testing.T, stream providerStream) {
	t.Helper()
	defer stream.Close()
	count := 0
	for stream.Next() {
		count++
	}
	if count == 0 || stream.Err() != nil {
		t.Fatalf("received %d events, error %v", count, stream.Err())
	}
}

func TestStandaloneProviderStreams(t *testing.T) {
	t.Run("responses", func(t *testing.T) {
		client, _ := responsesClient(t, true, nil)
		o, verify := standaloneTestOptions(t, client)
		consumeProviderStream(t, NewResponseStreaming(t.Context(), responseParams(), o))
		checkStandaloneReceipt(t, o, verify, "resp_fixture")
	})
	t.Run("messages", func(t *testing.T) {
		client, _ := messagesClient(t, true, nil)
		o, verify := standaloneTestOptions(t, client)
		consumeProviderStream(t, NewMessageStreaming(t.Context(), messageParams(), o))
		checkStandaloneReceipt(t, o, verify, "msg_fixture")
	})
}

func TestStandaloneStreamSetupErrors(t *testing.T) {
	o := StandaloneInferenceOptions{MaxRetries: -1}
	for _, stream := range []providerStream{
		NewChatCompletionStreaming(t.Context(), typedChatRequest(), o),
		NewResponseStreaming(t.Context(), responseParams(), o),
		NewMessageStreaming(t.Context(), messageParams(), o),
	} {
		if stream.Next() {
			t.Fatal("received an event after setup failed")
		}
		requireCode(t, stream.Err(), "api.invalid_input")
		if err := stream.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStandaloneGatewayOnlyEndpointsRejectModelSignatures(t *testing.T) {
	t.Run("responses", func(t *testing.T) {
		client, fixture := responsesClient(t, false, nil)
		fixture.provider = true
		o, verify := standaloneTestOptions(t, client)
		if _, err := NewResponse(t.Context(), responseParams(), o); err != nil {
			t.Fatal(err)
		}
		_, err := VerifyResponse(t.Context(), o.Receipt, verify)
		requireCode(t, err, "signature.kind_mismatch")
	})
	t.Run("messages", func(t *testing.T) {
		client, fixture := messagesClient(t, true, nil)
		fixture.provider = true
		o, verify := standaloneTestOptions(t, client)
		consumeProviderStream(t, NewMessageStreaming(t.Context(), messageParams(), o))
		_, err := VerifyResponse(t.Context(), o.Receipt, verify)
		requireCode(t, err, "signature.kind_mismatch")
	})
}
