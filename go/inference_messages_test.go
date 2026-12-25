package nearai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	ant "github.com/anthropics/anthropic-sdk-go/v2"
	antoption "github.com/anthropics/anthropic-sdk-go/v2/option"
)

type messagesFixture struct {
	cloud                       *fakeCloud
	raw                         []byte
	streaming, tamper, provider bool
	status                      int
}

func (f *messagesFixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v1/messages" {
		f.cloud.ServeHTTP(w, r)
		return
	}
	f.cloud.chats.Add(1)
	if f.cloud.attestations.Load() == 0 {
		f.cloud.t.Error("request sent before preflight")
	}
	if r.Header.Get("Authorization") != "Bearer test" || r.Header.Get(NoAliasingHeader) != "true" || r.Header.Get("X-Client-Pub-Key") != "" || r.Header.Get("X-Model-Pub-Key") != "" || r.Header.Get("Anthropic-Version") == "" || r.Header.Get("X-Api-Key") != "" {
		f.cloud.t.Error("incorrect inference headers")
	}
	body, _ := io.ReadAll(r.Body)
	var request map[string]any
	json.Unmarshal(body, &request)
	items := request["messages"].([]any)
	if items[1].(map[string]any)["role"] != "user" {
		f.cloud.t.Error("replay input not preserved")
	}
	sig := f.cloud.completionSignature(body, f.raw, f.provider)
	f.cloud.mu.Lock()
	f.cloud.signatures["msg_fixture"] = sig
	f.cloud.mu.Unlock()
	visible := f.raw
	if f.tamper {
		visible = bytes.ReplaceAll(visible, []byte("Hello"), []byte("Altered"))
	}
	writeChunkedResponse(w, visible, f.streaming, f.status)
}

func messageInput(streaming bool) map[string]any {
	return map[string]any{"model": "canonical/model", "max_tokens": 128, "stream": streaming, "messages": []any{
		map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "tool_use", "id": "prior", "name": "weather", "input": map[string]any{}}}},
		map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "tool_use_id": "prior", "content": `{"temperature":20}`}}},
	}}
}
func messagesClient(t *testing.T, streaming bool, modify func(*InferenceOptions)) (*InferenceClient, *messagesFixture) {
	t.Helper()
	path := "../test-fixtures/messages/message.json"
	if streaming {
		path = "../test-fixtures/messages/message.sse"
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	cloud := newFakeCloud(t)
	cloud.tee = true
	f := &messagesFixture{cloud: cloud, raw: raw, streaming: streaming}
	c, _ := fakeClient(t, f, modify)
	return c, f
}
func messageParams() MessagesNewParams {
	return MessagesNewParams{Model: "canonical/model", MaxTokens: 128, Messages: []ant.MessageParam{
		ant.NewAssistantMessage(ant.NewToolUseBlock("prior", map[string]any{}, "weather")),
		ant.NewUserMessage(ant.NewToolResultBlock("prior", `{"temperature":20}`, false)),
	}}
}
func sendMessage(t *testing.T, c *InferenceClient, streaming bool) ([]byte, error) {
	t.Helper()
	if !streaming {
		result, err := c.Messages.New(context.Background(), messageParams())
		if err != nil {
			return nil, err
		}
		return []byte(result.RawJSON()), nil
	}
	body, _ := json.Marshal(messageInput(true))
	req, _ := http.NewRequest("POST", c.BaseURL()+"messages", bytes.NewReader(body))
	res, e := c.HTTPClient().Do(req)
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	return io.ReadAll(res.Body)
}
func TestMessagesCustomPrefixAndProtocolHeaders(t *testing.T) {
	for _, override := range []bool{false, true} {
		t.Run(fmt.Sprintf("override=%t", override), func(t *testing.T) {
			f := newFakeCloud(t)
			handler := http.StripPrefix("/custom/api", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/messages" {
					version, beta := "2026-10-21", ""
					if override {
						version, beta = "2023-06-01", "test-beta"
					}
					if r.Header.Get("Anthropic-Version") != version || r.Header.Get("Anthropic-Beta") != beta {
						t.Errorf("unexpected Anthropic headers: version=%q beta=%q", r.Header.Get("Anthropic-Version"), r.Header.Get("Anthropic-Beta"))
					}
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"type":"message","id":"msg_custom","content":[]}`)
					return
				}
				r.URL.RawPath = "/v1" + r.URL.EscapedPath()
				r.URL.Path = "/v1" + r.URL.Path
				f.ServeHTTP(w, r)
			}))
			c, _ := fakeClient(t, handler, func(o *InferenceOptions) {
				o.BaseURL = strings.TrimSuffix(o.BaseURL, "/v1") + "/custom/api/"
				o.Headers = http.Header{"Anthropic-Version": {"2026-10-21"}}
			})
			var opts []antoption.RequestOption
			if override {
				opts = append(opts, antoption.WithHeader("anthropic-version", "2023-06-01"), antoption.WithHeader("anthropic-beta", "test-beta"))
			}
			msg, err := c.Messages.New(t.Context(), MessagesNewParams{Model: "canonical/model", MaxTokens: 8, Messages: []ant.MessageParam{ant.NewUserMessage(ant.NewTextBlock("Hello"))}}, opts...)
			if err != nil {
				t.Fatal(err)
			}
			if msg.ID != "msg_custom" {
				t.Fatal("missing message ID")
			}
		})
	}
}

func TestMessagesExactGatewayReceipts(t *testing.T) {
	for _, tc := range []struct {
		name      string
		streaming bool
		algo      SigningAlgo
	}{
		{"json", false, Ed25519},
		{"sse", true, ECDSA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f := messagesClient(t, tc.streaming, func(o *InferenceOptions) { o.SigningAlgo = tc.algo })
			if tc.algo == ECDSA {
				f.cloud.useECDSA()
			}
			if tc.streaming {
				events := c.Messages.NewStreaming(t.Context(), messageParams())
				defer events.Close()
				var last, id string
				var sawDelta bool
				for events.Next() {
					event := events.Current()
					last = event.Type
					if last == "message_start" {
						id = event.Message.ID
					}
					if last == "content_block_delta" && event.Delta.Type == "input_json_delta" {
						sawDelta = true
					}
				}
				if events.Err() != nil || !sawDelta || last != "message_stop" || id != "msg_fixture" {
					t.Fatalf("invalid message stream: %s %s %v", id, last, events.Err())
				}
			} else {
				result, err := c.Messages.New(t.Context(), messageParams())
				if err != nil {
					t.Fatal(err)
				}
				if result.ID != "msg_fixture" || len(result.Content) != 2 || result.Content[1].Type != "tool_use" || result.Content[1].Name != "weather" {
					t.Fatal("missing tool use")
				}
			}
			receipt, e := c.VerifyResponse(context.Background(), "msg_fixture")
			if e != nil {
				t.Fatal(e)
			}
			if receipt.SignatureKind != "gateway" || receipt.Signature.SignedText == "" || receipt.Signature.Signer.SigningAlgo != tc.algo {
				t.Fatal("wrong receipt")
			}
			_, e = c.VerifyResponse(context.Background(), "toolu_fixture")
			requireCode(t, e, "api.completion_not_found")
			if f.cloud.chats.Load() != 1 {
				t.Fatal("inference repeated")
			}
		})
	}
}
func TestMessagesTamperingAndProviderReceipts(t *testing.T) {
	for _, streaming := range []bool{false, true} {
		for _, provider := range []bool{false, true} {
			c, f := messagesClient(t, streaming, nil)
			f.provider = provider
			f.tamper = !provider
			if _, e := sendMessage(t, c, streaming); e != nil {
				t.Fatal(e)
			}
			_, e := c.VerifyResponse(context.Background(), "msg_fixture")
			code := "signature.payload_mismatch"
			if provider {
				code = "signature.kind_mismatch"
			}
			requireCode(t, e, code)
		}
	}
}
func TestMessagesMissingIDsAndHTTPErrors(t *testing.T) {
	for _, streaming := range []bool{false, true} {
		c, f := messagesClient(t, streaming, nil)
		f.raw = []byte(`{"output":[]}`)
		if streaming {
			f.raw = []byte("data: {\"id\":\"item-only\",\"item\":{\"id\":\"msg_1\"}}\n\n")
		}
		_, e := sendMessage(t, c, streaming)
		requireCode(t, e, "api.invalid_response")
	}
	c, f := messagesClient(t, false, nil)
	f.status = 400
	_, e := sendMessage(t, c, false)
	var status *ant.Error
	if !errors.As(e, &status) || status.StatusCode != f.status {
		t.Fatalf("expected HTTP %d, got %v", f.status, e)
	}
	_, e = c.VerifyResponse(context.Background(), "msg_fixture")
	requireCode(t, e, "api.completion_not_found")
}
func TestMessagesRejectUnsupportedBeforeIO(t *testing.T) {
	c, f := messagesClient(t, false, func(o *InferenceOptions) { o.E2EE = true })
	_, e := sendMessage(t, c, false)
	requireCode(t, e, "api.invalid_input")
	if f.cloud.attestations.Load() != 0 {
		t.Fatal("E2EE triggered I/O")
	}
	c, f = messagesClient(t, false, nil)
	for _, path := range []string{c.BaseURL() + "messages/msg_fixture", "https://other.test/v1/messages"} {
		req, _ := http.NewRequest("POST", path, strings.NewReader(`{"model":"canonical/model","input":"Hi"}`))
		_, e = c.RoundTrip(req)
		requireCode(t, e, "api.invalid_input")
	}
	if f.cloud.attestations.Load() != 0 {
		t.Fatal("unsupported endpoint triggered I/O")
	}
}

func TestMessagesCloseBeforeCompletion(t *testing.T) {
	c, f := messagesClient(t, true, nil)
	body, _ := json.Marshal(messageInput(true))
	req, _ := http.NewRequest("POST", c.BaseURL()+"messages", bytes.NewReader(body))
	res, err := c.HTTPClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	one := make([]byte, 1)
	if _, err = res.Body.Read(one); err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	_, err = c.VerifyResponse(context.Background(), "msg_fixture")
	requireCode(t, err, "api.completion_not_found")
	if f.cloud.chats.Load() != 1 {
		t.Fatal("inference replayed")
	}
}

func TestMessagesDuplicateIDPreservesOriginalReceipt(t *testing.T) {
	for _, streaming := range []bool{false, true} {
		t.Run(fmt.Sprint(streaming), func(t *testing.T) {
			client, fixture := messagesClient(t, streaming, nil)
			if _, err := sendMessage(t, client, streaming); err != nil {
				t.Fatal(err)
			}
			original, err := client.VerifyResponse(context.Background(), "msg_fixture")
			if err != nil {
				t.Fatal(err)
			}
			_, err = sendMessage(t, client, streaming)
			requireCode(t, err, "api.duplicate_completion_id")
			verified, err := client.VerifyResponse(context.Background(), "msg_fixture")
			if err != nil || verified.ID != original.ID {
				t.Fatal(verified, err)
			}
			if fixture.cloud.signatureCalls.Load() != 1 || fixture.cloud.chats.Load() != 2 {
				t.Fatal("duplicate ID replaced the original receipt")
			}
		})
	}
}

// Exercise signed fixtures through the public transport and receipt API.
func TestMessagesStreamContract(t *testing.T) {
	const start = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_fixture\"}}\n\n"
	for _, tc := range streamReceiptCases(t, "messages") {
		t.Run(tc.Name, func(t *testing.T) {
			client, fixture := messagesClient(t, true, nil)
			visible := []byte(start + tc.Ending)
			fixture.raw = visible
			if tc.Error == "" {
				fixture.raw = append(fixture.raw, []byte("data: tail\n\n\xff")...)
			}
			body, err := sendMessage(t, client, true)
			if tc.Error == "" {
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(body, visible) {
					t.Fatal("response bytes changed")
				}
				receipt, err := client.VerifyResponse(context.Background(), "msg_fixture")
				if err != nil || receipt.ID != "msg_fixture" || receipt.SignatureKind != "gateway" {
					t.Fatalf("receipt: %+v, %v", receipt, err)
				}
			} else {
				requireCode(t, err, tc.Error)
				_, err = client.VerifyResponse(context.Background(), "msg_fixture")
				requireCode(t, err, tc.Error)

			}
			_, err = client.VerifyResponse(context.Background(), "other")
			requireCode(t, err, "api.completion_not_found")
			if fixture.cloud.chats.Load() != 1 {
				t.Fatal("inference replayed")
			}
			wantCalls := 0
			if tc.Error == "" {
				wantCalls = 1
			}
			if got := int(fixture.cloud.signatureCalls.Load()); got != wantCalls {
				t.Fatalf("signature requests: got %d, want %d", got, wantCalls)
			}
		})
	}
}

func TestMessagesZeroResponseTTL(t *testing.T) {
	for _, streaming := range []bool{false, true} {
		t.Run(fmt.Sprint(streaming), func(t *testing.T) {
			client, fixture := messagesClient(t, streaming, func(o *InferenceOptions) {
				zero := time.Duration(0)
				o.ResponseTTL = &zero
			})
			for range 2 {
				if _, err := sendMessage(t, client, streaming); err != nil {
					t.Fatal(err)
				}
				_, err := client.VerifyResponse(context.Background(), "msg_fixture")
				requireCode(t, err, "api.completion_not_found")
			}
			if fixture.cloud.signatureCalls.Load() != 0 {
				t.Fatal("zero TTL fetched a receipt")
			}
		})
	}
}

func TestMessagesExpiredIDCanBeReused(t *testing.T) {
	for _, streaming := range []bool{false, true} {
		t.Run(fmt.Sprint(streaming), func(t *testing.T) {
			c, f := messagesClient(t, streaming, nil)
			for i := 0; i < 2; i++ {
				if _, err := sendMessage(t, c, streaming); err != nil {
					t.Fatal(err)
				}
				if _, err := c.VerifyResponse(t.Context(), "msg_fixture"); err != nil {
					t.Fatal(err)
				}
				if i == 0 {
					c.mu.Lock()
					c.responses["msg_fixture"].expires = time.Now()
					c.mu.Unlock()
					_, err := c.VerifyResponse(t.Context(), "msg_fixture")
					requireCode(t, err, "api.completion_not_found")
				}
			}
			if f.cloud.signatureCalls.Load() != 2 {
				t.Fatal("expected a new receipt lookup after expiry")
			}
		})
	}
}

func TestMalformedMessageStreamRespectsResponseCache(t *testing.T) {
	const start = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_fixture\"}}\n\n"
	for _, scenario := range []string{"duplicate", "cleared", "unknown", "disabled"} {
		t.Run(scenario, func(t *testing.T) {
			c, f := messagesClient(t, true, func(o *InferenceOptions) {
				if scenario == "disabled" {
					zero := time.Duration(0)
					o.ResponseTTL = &zero
				}
			})
			if scenario == "duplicate" {
				if _, err := sendMessage(t, c, true); err != nil {
					t.Fatal(err)
				}
				if _, err := c.VerifyResponse(t.Context(), "msg_fixture"); err != nil {
					t.Fatal(err)
				}
			}
			f.raw = []byte(start)
			if scenario == "unknown" {
				f.raw = []byte("data: invalid\n\n")
			}
			req, err := http.NewRequest("POST", c.BaseURL()+"messages", bytes.NewReader(fixtureJSON(t, messageInput(true))))
			if err != nil {
				t.Fatal(err)
			}
			response, err := c.HTTPClient().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if scenario == "cleared" {
				c.ClearResponseCache()
			}
			_, err = io.ReadAll(response.Body)
			// A duplicate is rejected on its first ID, before the missing end event.
			if scenario == "duplicate" {
				requireCode(t, err, "api.duplicate_completion_id")
			} else {
				requireCode(t, err, "api.invalid_response")
			}
			_, err = c.VerifyResponse(t.Context(), "msg_fixture")
			if scenario == "duplicate" {
				if err != nil || f.cloud.signatureCalls.Load() != 1 || f.cloud.chats.Load() != 2 {
					t.Fatal("original receipt lost", err)
				}
			} else {
				requireCode(t, err, "api.completion_not_found")
				if f.cloud.signatureCalls.Load() != 0 || f.cloud.chats.Load() != 1 {
					t.Fatal("unexpected receipt lookup or repeated inference")
				}
			}
		})
	}
}

func TestMessagesAcceptVerifiedEvidenceWithoutRoutingKey(t *testing.T) {
	var checks, golden int
	client, fixture := messagesClient(t, false, func(o *InferenceOptions) {
		o.ModelVerification.Policy.Deployment = func(context.Context, string, MeasuredDeployment) error {
			checks++
			return nil
		}
		o.GoldenMeasurements = GoldenMeasurementsVerifierFunc(func(_ context.Context, _ VerifiedAttestation, models []VerifiedAttestation) (*GoldenMeasurementsResult, error) {
			golden++
			if len(models) != 1 {
				t.Fatalf("expected one model report, got %d", len(models))
			}
			return &GoldenMeasurementsResult{}, nil
		})
	})
	f := fixture.cloud
	f.missingModelKey = true
	if _, err := client.Messages.New(t.Context(), messageParams()); err != nil {
		t.Fatal(err)
	}
	if checks != 1 || golden != 1 {
		t.Fatal("Messages skipped a model check")
	}
	_, err := client.Chat.Completions.New(t.Context(), typedChatRequest())
	requireCode(t, err, "e2ee.model_public_key_required")
	_, err = client.VerifyDeployment(t.Context(), "canonical/model")
	requireCode(t, err, "e2ee.model_public_key_required")
	if f.chats.Load() != 1 {
		t.Fatal("sent unpinned Chat")
	}
	f.missingModelKey = false
	if _, err := client.Chat.Completions.New(t.Context(), typedChatRequest()); err != nil {
		t.Fatal(err)
	}
	if f.chats.Load() != 2 || golden != 2 {
		t.Fatal("failed to recover with a usable key")
	}
}

func TestMessagesRejectWrongModelAlgorithm(t *testing.T) {
	client, fixture := messagesClient(t, false, nil)
	f := fixture.cloud
	f.modelCloud = newFakeCloud(t)
	f.modelCloud.useECDSA()
	f.missingModelKey = true
	_, err := client.Messages.New(t.Context(), messageParams())
	requireCode(t, err, "e2ee.model_public_key_required")
	if f.chats.Load() != 0 {
		t.Fatal("sent request with mismatched evidence")
	}
}
