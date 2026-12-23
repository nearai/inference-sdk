package nearai

import (
	"testing"

	ant "github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/openai/openai-go/v3/responses"
)

func standaloneTestOptions(client *InferenceClient) InferenceOptions {
	o := client.options
	o.Receipt = new(ResponseReceipt)
	return o
}

func checkStandaloneReceipt(t *testing.T, o InferenceOptions, id string) {
	t.Helper()
	result, err := VerifyResponse(t.Context(), o.Receipt)
	if err != nil || id == "" || result.ID != id {
		t.Fatalf("verify receipt for %q: got %q, %v", id, result.ID, err)
	}
}

func TestStandaloneNativeProviders(t *testing.T) {
	t.Run("responses", func(t *testing.T) {
		client, _ := responsesClient(t, false, nil)
		o := standaloneTestOptions(client)
		var result *responses.Response
		result, err := NewResponse(t.Context(), responseParams(), o)
		if err != nil {
			t.Fatal(err)
		}
		checkStandaloneReceipt(t, o, result.ID)
	})
	t.Run("messages", func(t *testing.T) {
		client, _ := messagesClient(t, false, nil)
		o := standaloneTestOptions(client)
		var result *ant.Message
		result, err := NewMessage(t.Context(), messageParams(), o)
		if err != nil {
			t.Fatal(err)
		}
		checkStandaloneReceipt(t, o, result.ID)
	})
	t.Run("systemone", func(t *testing.T) {
		client, cloud := systemOneClient(t, true, Ed25519, nil)
		o := standaloneTestOptions(client)
		result, err := SystemOne(t.Context(), systemOneRequest(), o)
		if err != nil || result.DecisionID != cloud.id {
			t.Fatalf("decision ID %q, error %v", result.DecisionID, err)
		}
		checkStandaloneReceipt(t, o, result.DecisionID)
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
		o := standaloneTestOptions(client)
		consumeProviderStream(t, NewResponseStreaming(t.Context(), responseParams(), o))
		checkStandaloneReceipt(t, o, "resp_fixture")
	})
	t.Run("messages", func(t *testing.T) {
		client, _ := messagesClient(t, true, nil)
		o := standaloneTestOptions(client)
		consumeProviderStream(t, NewMessageStreaming(t.Context(), messageParams(), o))
		checkStandaloneReceipt(t, o, "msg_fixture")
	})
}

func TestStandaloneStreamSetupErrors(t *testing.T) {
	o := InferenceOptions{MaxRetries: -1}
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
