package nearai

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	ant "github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/openai/openai-go/v3/responses"
)

func testDeploymentOptions(o InferenceOptions) VerifyDeploymentOptions {
	return VerifyDeploymentOptions{
		ClientOptions: o.ClientOptions, MaxRetries: o.MaxRetries, SigningAlgo: o.SigningAlgo,
		ModelKeyMode: o.ModelKeyMode, OHTTP: o.OHTTP, DisableTLSBinding: o.DisableTLSBinding,
		GatewayVerification: o.GatewayVerification, ModelVerification: o.ModelVerification,
		GoldenMeasurements: o.GoldenMeasurements,
	}
}

func standaloneTestOptions(t *testing.T, client *InferenceClient) (ResponseOptions, VerifyResponseOptions) {
	t.Helper()
	o := testDeploymentOptions(client.options)
	deployment, err := VerifyDeployment(t.Context(), "canonical/model", o)
	if err != nil {
		t.Fatal(err)
	}
	return ResponseOptions{
		ClientOptions: o.ClientOptions, ModelKey: deployment.ModelKey, Receipt: NewResponseReceipt(),
	}, VerifyResponseOptions{ClientOptions: o.ClientOptions, Gateway: deployment.Gateway, Models: deployment.Models}
}

func standaloneMessageOptions(t *testing.T, client *InferenceClient) (MessageOptions, VerifyResponseOptions) {
	t.Helper()
	o, verify := standaloneTestOptions(t, client)
	return MessageOptions{ClientOptions: o.ClientOptions, Receipt: o.Receipt}, verify
}

func checkStandaloneReceipt(t *testing.T, receipt *ResponseReceipt, verification VerifyResponseOptions, id string) {
	t.Helper()
	if got, err := receipt.ID(); err != nil || got != id {
		t.Fatalf("receipt ID: got %q, %v, want %q", got, err, id)
	}
	result, err := VerifyResponse(t.Context(), receipt, verification)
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
		checkStandaloneReceipt(t, o.Receipt, verify, result.ID)
	})
	t.Run("messages", func(t *testing.T) {
		client, _ := messagesClient(t, false, nil)
		o, verify := standaloneMessageOptions(t, client)
		var result *ant.Message
		result, err := NewMessage(t.Context(), messageParams(), o)
		if err != nil {
			t.Fatal(err)
		}
		checkStandaloneReceipt(t, o.Receipt, verify, result.ID)
	})
	t.Run("systemone", func(t *testing.T) {
		client, cloud := systemOneClient(t, true, Ed25519, nil)
		o, verify := standaloneTestOptions(t, client)
		result, err := SystemOne(t.Context(), systemOneRequest(), o)
		if err != nil || result.DecisionID != cloud.id {
			t.Fatalf("decision ID %q, error %v", result.DecisionID, err)
		}
		checkStandaloneReceipt(t, o.Receipt, verify, result.DecisionID)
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
		checkStandaloneReceipt(t, o.Receipt, verify, "resp_fixture")
	})
	t.Run("messages", func(t *testing.T) {
		client, _ := messagesClient(t, true, nil)
		o, verify := standaloneMessageOptions(t, client)
		consumeProviderStream(t, NewMessageStreaming(t.Context(), messageParams(), o))
		checkStandaloneReceipt(t, o.Receipt, verify, "msg_fixture")
	})
}

func TestStandaloneStreamSetupErrors(t *testing.T) {
	for _, stream := range []providerStream{
		NewChatCompletionStreaming(t.Context(), typedChatRequest(), ChatCompletionOptions{MaxRetries: -1}),
		NewResponseStreaming(t.Context(), responseParams(), ResponseOptions{MaxRetries: -1}),
		NewMessageStreaming(t.Context(), messageParams(), MessageOptions{MaxRetries: -1}),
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
		o, verify := standaloneMessageOptions(t, client)
		consumeProviderStream(t, NewMessageStreaming(t.Context(), messageParams(), o))
		_, err := VerifyResponse(t.Context(), o.Receipt, verify)
		requireCode(t, err, "signature.kind_mismatch")
	})
}

func TestProviderStreamMismatch(t *testing.T) {
	for _, wantStream := range []bool{true, false} {
		for _, endpoint := range []inferenceEndpoint{chatEndpoint, responsesEndpoint, messagesEndpoint} {
			t.Run(fmt.Sprintf("%s/stream=%t", endpoint.path, wantStream), func(t *testing.T) {
				sends := 0
				options := ClientOptions{HTTPClient: &http.Client{Transport: cloudTestTransport(func(r *http.Request) (*http.Response, error) {
					sends++
					media, body := "application/json", `{"id":"unexpected"}`
					if !wantStream {
						media, body = "text/event-stream", "data: {\"id\":\"unexpected\"}\n\n"
					}
					return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {media}}, Body: io.NopCloser(strings.NewReader(body))}, nil
				})}}
				receipt := NewResponseReceipt()
				var err error
				switch endpoint {
				case chatEndpoint:
					o := ChatCompletionOptions{ClientOptions: options, Receipt: receipt, MaxRetries: 1}
					if wantStream {
						err = streamStartError(t, NewChatCompletionStreaming(t.Context(), typedChatRequest(), o))
					} else {
						_, err = NewChatCompletion(t.Context(), typedChatRequest(), o)
					}
				case responsesEndpoint:
					o := ResponseOptions{ClientOptions: options, Receipt: receipt, MaxRetries: 1}
					if wantStream {
						err = streamStartError(t, NewResponseStreaming(t.Context(), responseParams(), o))
					} else {
						_, err = NewResponse(t.Context(), responseParams(), o)
					}
				case messagesEndpoint:
					o := MessageOptions{ClientOptions: options, Receipt: receipt, MaxRetries: 1}
					if wantStream {
						err = streamStartError(t, NewMessageStreaming(t.Context(), messageParams(), o))
					} else {
						_, err = NewMessage(t.Context(), messageParams(), o)
					}
				}
				requireCode(t, err, "api.invalid_response")
				_, err = receipt.ID()
				requireCode(t, err, "api.completion_not_found")
				if sends != 1 {
					t.Fatalf("sent %d requests", sends)
				}
			})
		}
	}
}
