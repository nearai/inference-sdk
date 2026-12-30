package nearai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	ant "github.com/anthropics/anthropic-sdk-go/v2"
	antoption "github.com/anthropics/anthropic-sdk-go/v2/option"
	openai "github.com/openai/openai-go/v3"
	openaioption "github.com/openai/openai-go/v3/option"
)

type inferenceRetryCases struct {
	SendCounts []struct {
		Endpoint        string
		Stream          bool
		Client, Request *int
		Sends           int
	} `json:"send_counts"`
	HTTPDecisions []struct {
		Status  int
		Headers map[string]string
		Sends   int
	} `json:"http_decisions"`
}

func loadRetryCases(t *testing.T) inferenceRetryCases {
	t.Helper()
	var cases inferenceRetryCases
	data, err := os.ReadFile("../test-fixtures/inference-retry.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	return cases
}

func TestEmptyResponseFailsWithoutReplay(t *testing.T) {
	for _, endpoint := range []string{"chat/completions", "messages", "responses"} {
		t.Run(endpoint, func(t *testing.T) {
			f := newFakeCloud(t)
			f.tee = true
			var sent atomic.Int32
			client, _ := fakeClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/"+endpoint {
					f.ServeHTTP(w, r)
					return
				}
				sent.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}), func(o *InferenceOptions) { o.MaxRetries = 2 })
			_, err := client.HTTPClient().Post(client.BaseURL()+endpoint, "application/json", strings.NewReader(`{"model":"canonical/model"}`))
			requireCode(t, err, "api.invalid_response")
			if sent.Load() != 1 || f.modelReports.Load() != 1 {
				t.Fatal("empty response triggered replay")
			}
		})
	}
}

func TestNegativeRetriesRejectedBeforePreflight(t *testing.T) {
	client, _ := fakeClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request to %s", r.URL.Path)
		w.WriteHeader(http.StatusBadRequest)
	}), nil)
	ctx := WithMaxRetries(t.Context(), -1)
	_, chat := client.Chat.Completions.New(ctx, typedChatRequest())
	_, message := client.Messages.New(ctx, messageParams())
	_, current := client.SystemOne(ctx, systemOneRequest())
	requireCode(t, chat, "api.invalid_input")
	requireCode(t, message, "api.invalid_input")
	requireCode(t, current, "api.invalid_input")
}

func TestInferenceRetrySendCount(t *testing.T) {
	for _, tc := range loadRetryCases(t).SendCounts {
		path := tc.Endpoint
		t.Run(fmt.Sprintf("%s/stream=%t/%d_sends", path, tc.Stream, tc.Sends), func(t *testing.T) {
			f := newFakeCloud(t)
			f.tee = true
			var firstBody string
			var calls atomic.Int32
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/"+path {
					body, err := io.ReadAll(r.Body)
					if err != nil {
						t.Error(err)
					}
					if calls.Add(1) == 1 {
						firstBody = string(body)
					} else if string(body) != firstBody {
						t.Error("request body changed on retry")
					}
					w.Header().Set("Retry-After-Ms", "1")
					w.WriteHeader(503)
					return
				}
				f.ServeHTTP(w, r)
			})
			client, _ := fakeClient(t, h, func(o *InferenceOptions) {
				if tc.Client != nil {
					o.MaxRetries = *tc.Client
				}
			})
			ctx := t.Context()
			var opts []openaioption.RequestOption
			var antOpts []antoption.RequestOption
			if tc.Request != nil {
				opts = append(opts, openaioption.WithMaxRetries(*tc.Request))
				antOpts = append(antOpts, antoption.WithMaxRetries(*tc.Request))
			}
			var err error
			switch path {
			case "chat/completions":
				if tc.Stream {
					err = streamStartError(t, client.Chat.Completions.NewStreaming(ctx, typedChatRequest(), opts...))
				} else {
					_, err = client.Chat.Completions.New(ctx, typedChatRequest(), opts...)
				}
			case "embeddings":
				_, err = client.Embeddings.New(ctx, embeddingParams(), opts...)
			case "responses":
				if tc.Stream {
					err = streamStartError(t, client.Responses.NewStreaming(ctx, responseParams(), opts...))
				} else {
					_, err = client.Responses.New(ctx, responseParams(), opts...)
				}
			case "messages":
				if tc.Stream {
					err = streamStartError(t, client.Messages.NewStreaming(ctx, messageParams(), antOpts...))
				} else {
					_, err = client.Messages.New(ctx, messageParams(), antOpts...)
				}
			case "systemone":
				if tc.Request != nil {
					ctx = WithMaxRetries(ctx, *tc.Request)
				}
				_, err = client.SystemOne(ctx, systemOneRequest())
			}
			requireInferenceHTTPStatus(t, err, 503)
			if f.attestations.Load() != 2 || f.modelReports.Load() != 1 || f.metadata.Load() != 1 || f.signatureCalls.Load() != 0 {
				t.Fatalf("reports=%d models=%d metadata=%d signatures=%d", f.attestations.Load(), f.modelReports.Load(), f.metadata.Load(), f.signatureCalls.Load())
			}
			if int(calls.Load()) != tc.Sends {
				t.Fatalf("sent %d, want %d; error %v", calls.Load(), tc.Sends, err)
			}
		})
	}
}

func requireInferenceHTTPStatus(t *testing.T, err error, status int) {
	t.Helper()
	var chat *openai.Error
	var message *ant.Error
	var decision *Error
	switch {
	case errors.As(err, &chat) && chat.StatusCode == status:
	case errors.As(err, &message) && message.StatusCode == status:
	case errors.As(err, &decision) && decision.Code == "api.http_status" && decision.Details["status"] == status:
	default:
		t.Fatalf("expected HTTP %d, got %v", status, err)
	}
}

// A rejected streaming request must fail before yielding an event.
func streamStartError(t *testing.T, s providerStream) error {
	t.Helper()
	defer s.Close()
	if s.Next() {
		t.Fatal("unexpected stream event")
	}
	return s.Err()
}

func TestProviderRetriesOHTTPRelay(t *testing.T) {
	for _, endpoint := range []string{"chat", "messages"} {
		for _, block := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/block=%t", endpoint, block), func(t *testing.T) {
				f := newFakeCloud(t)
				raw, err := os.ReadFile("../test-fixtures/messages/message.json")
				if err != nil {
					t.Fatal(err)
				}
				relay := testOHTTPHandler(t, f, &messagesFixture{cloud: f, raw: raw}, false)
				var sends atomic.Int32
				h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/ohttp" && sends.Add(1) == 1 {
						if block {
							w.Header().Set("X-Should-Retry", "false")
						}
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					relay.ServeHTTP(w, r)
				})
				c, _ := fakeClient(t, h, func(o *InferenceOptions) {
					o.OHTTP, o.MaxRetries = true, 1
				})
				id := "chat-1"
				if endpoint == "messages" {
					id = "msg_fixture"
					_, err = c.Messages.New(t.Context(), messageParams())
				} else {
					_, err = c.Chat.Completions.New(t.Context(), typedChatRequest())
				}
				if block {
					requireInferenceHTTPStatus(t, err, 503)
					if sends.Load() != 1 || f.chats.Load() != 0 {
						t.Fatal("retried a relay refusal")
					}
					return
				}
				if err != nil || sends.Load() != 2 || f.chats.Load() != 1 {
					t.Fatalf("relay=%d inference=%d err=%v", sends.Load(), f.chats.Load(), err)
				}
				if _, err := c.VerifyResponse(t.Context(), id); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestInferenceRetryHTTPDecision(t *testing.T) {
	for _, tc := range loadRetryCases(t).HTTPDecisions {
		t.Run(fmt.Sprint(tc.Status, tc.Headers), func(t *testing.T) {
			f := newFakeCloud(t)
			var sends atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/chat/completions" && sends.Add(1) == 1 {
					for k, v := range tc.Headers {
						w.Header().Set(k, v)
					}
					w.WriteHeader(tc.Status)
					return
				}
				f.ServeHTTP(w, r)
			})
			client, _ := fakeClient(t, handler, func(o *InferenceOptions) { o.MaxRetries = 1 })
			result, err := client.Chat.Completions.New(t.Context(), typedChatRequest())
			if tc.Sends == 1 {
				requireInferenceHTTPStatus(t, err, tc.Status)
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if _, err := client.VerifyResponse(t.Context(), result.ID); err != nil {
					t.Fatal(err)
				}
			}
			if int(sends.Load()) != tc.Sends {
				t.Fatalf("sent %d, want %d", sends.Load(), tc.Sends)
			}
		})
	}
}

func TestInferenceRetryTransportFailure(t *testing.T) {
	for _, tc := range []struct {
		name     string
		timeout  bool
		failures int32
	}{
		{"disconnect", false, 1},
		{"timeout", true, 1},
		{"timeout exhausted", true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			release := make(chan struct{})
			defer close(release)
			f := newFakeCloud(t)
			var sends atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/chat/completions" && sends.Add(1) <= tc.failures {
					if tc.timeout {
						<-release
					} else {
						conn, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						conn.Close()
					}
					return
				}
				f.ServeHTTP(w, r)
			})
			transport := http.DefaultTransport.(*http.Transport).Clone()
			transport.ResponseHeaderTimeout = time.Second
			t.Cleanup(transport.CloseIdleConnections)
			client, _ := fakeClient(t, handler, func(o *InferenceOptions) { o.MaxRetries = 1; o.HTTPClient = &http.Client{Transport: transport} })
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			result, err := client.Chat.Completions.New(ctx, typedChatRequest())
			if sends.Load() != 2 {
				t.Fatalf("sent %d, want 2", sends.Load())
			}
			if tc.failures == 2 {
				if !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
					t.Fatalf("want transport timeout, got %v (context %v)", err, ctx.Err())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err = client.VerifyResponse(t.Context(), result.ID); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestInferenceRetryServerDelayAndExponentialBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := inference{ctx: t.Context(), options: InferenceOptions{MaxRetries: 3}}
		var times []time.Time
		response, err := client.retryInference(t.Context(), func() (*http.Response, error) {
			times = append(times, time.Now())
			r := &http.Response{StatusCode: 503, Header: make(http.Header), Body: http.NoBody}
			if len(times) == 1 {
				r.Header.Set("retry-after-ms", "25")
			}
			if len(times) == 4 {
				r.StatusCode = 200
			}
			return r, nil
		})
		if err != nil || response.StatusCode != 200 || len(times) != 4 {
			t.Fatalf("sends=%d, err=%v", len(times), err)
		}
		if d := times[1].Sub(times[0]); d != 25*time.Millisecond {
			t.Fatalf("server delay %v", d)
		}
		for i, base := range []time.Duration{time.Second, 2 * time.Second} {
			if d := times[i+2].Sub(times[i+1]); d < base*3/4 || d > base {
				t.Fatalf("backoff %v outside [%v, %v]", d, base*3/4, base)
			}
		}
	})
}

func TestInferenceRetryConcurrentLimits(t *testing.T) {
	f := newFakeCloud(t)
	var counts [2]atomic.Int32
	started := make(chan struct{})
	var once sync.Once
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			f.ServeHTTP(w, r)
			return
		}
		i := 0
		if r.Header.Get("X-Test-Call") == "retry" {
			i = 1
		}
		counts[i].Add(1)
		if counts[0].Load() > 0 && counts[1].Load() > 0 {
			once.Do(func() { close(started) })
		}
		select {
		case <-started:
		case <-r.Context().Done():
			return
		}
		w.Header().Set("retry-after-ms", "1")
		w.WriteHeader(503)
	})
	client, _ := fakeClient(t, handler, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for i, tag := range []string{"single", "retry"} {
		wg.Go(func() {
			_, err := client.Chat.Completions.New(ctx, typedChatRequest(), openaioption.WithMaxRetries(2*i), openaioption.WithHeader("X-Test-Call", tag))
			if err == nil {
				t.Error("expected failed Chat")
			}
		})
	}
	wg.Wait()
	if counts[0].Load() != 1 || counts[1].Load() != 3 {
		t.Fatalf("sent %d and %d, want 1 and 3", counts[0].Load(), counts[1].Load())
	}
}

func TestInferenceRetryDecryptionFailureDoesNotReplay(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%t", stream), func(t *testing.T) {
			f := newFakeCloud(t)
			f.tee, f.encrypt, f.stream = true, true, stream
			client, _ := fakeClient(t, f, func(o *InferenceOptions) { o.E2EE = true; o.MaxRetries = 2 })
			receiptError := "api.completion_not_found"
			if stream {
				f.streamBody = "data: {\"id\":\"chat-1\",\"choices\":[]}\n\n" +
					"data: {\"id\":\"chat-1\",\"choices\":[{\"delta\":{\"content\":\"invalid\"}}]}\n\n" +
					"data: [DONE]\n\n"
				events := client.Chat.Completions.NewStreaming(t.Context(), typedChatRequest())
				defer events.Close()
				if !events.Next() || events.Current().ID != "chat-1" || events.Next() {
					t.Fatalf("expected a single valid event: %v", events.Err())
				}
				requireCode(t, events.Err(), "e2ee.decryption_failed")
				receiptError = "e2ee.decryption_failed"
			} else {
				f.streamBody = `{"id":"chat-1","choices":[{"message":{"content":"invalid"}}]}`
				_, err := client.Chat.Completions.New(t.Context(), typedChatRequest())
				requireCode(t, err, "e2ee.decryption_failed")
			}
			_, err := client.VerifyResponse(t.Context(), "chat-1")
			requireCode(t, err, receiptError)
			if f.chats.Load() != 1 || f.signatureCalls.Load() != 0 {
				t.Fatalf("sent %d, signatures %d", f.chats.Load(), f.signatureCalls.Load())
			}
		})
	}
}

func TestInferenceRetryCancelDuringRetryAfter(t *testing.T) {
	f := newFakeCloud(t)
	called := make(chan struct{}, 2)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			f.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(429)
		called <- struct{}{}
	})
	client, _ := fakeClient(t, h, func(o *InferenceOptions) { o.MaxRetries = 2 })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := client.Chat.Completions.New(ctx, typedChatRequest()); done <- err }()
	select {
	case <-called:
		cancel()
	case err := <-done:
		t.Fatalf("failed before inference: %v", err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected cancellation")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation did not interrupt request")
	}
	if len(called) > 0 {
		t.Fatal("cancelled request was sent again")
	}
}

func TestInferenceRetryGatewayEncryptedChat(t *testing.T) {
	f := newFakeCloud(t)
	f.tee, f.encrypt = true, true
	var keys []string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/chat/completions" {
			keys = append(keys, r.Header.Get("X-Client-Pub-Key"))
			if len(keys) == 1 {
				w.Header().Set("Retry-After-Ms", "1")
				w.WriteHeader(429)
				return
			}
		}
		f.ServeHTTP(w, r)
	})
	client, _ := fakeClient(t, h, func(o *InferenceOptions) { o.E2EE = true; o.MaxRetries = 1 })
	ctx := context.Background()
	result, err := client.Chat.Completions.New(ctx, typedChatRequest())
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := client.VerifyResponse(ctx, result.ID)
	if err != nil || receipt.ID != result.ID {
		t.Fatalf("receipt mismatch: %v, %v", receipt, err)
	}
	if len(keys) != 2 || keys[0] == "" || keys[1] == "" || keys[0] == keys[1] {
		t.Fatal("expected two distinct encryption keys")
	}
}

func TestInferenceRetryIndependentCloudRequests(t *testing.T) {
	cloud := newFakeCloud(t)
	cloud.tee = true
	var gateway, metadata, model, signature atomic.Int32
	client, _ := fakeClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var attempts *atomic.Int32
		switch r.URL.EscapedPath() {
		case "/v1/attestation/report":
			attempts = &gateway
			if r.URL.Query().Has("model") {
				attempts = &model
			}
		case "/v1/model/canonical%2Fmodel":
			attempts = &metadata
		case "/v1/signature/chat-1":
			attempts = &signature
		}
		if attempts != nil && attempts.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		cloud.ServeHTTP(w, r)
	}), func(o *InferenceOptions) { o.MaxRetries = 1 })
	// The provider override governs inference only. Each Cloud request keeps
	// its own client budget, including the later signature lookup.
	reply, err := client.Chat.Completions.New(t.Context(), typedChatRequest(), openaioption.WithMaxRetries(0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.VerifyResponse(t.Context(), reply.ID); err != nil {
		t.Fatal(err)
	}
	if gateway.Load() != 2 || metadata.Load() != 2 || model.Load() != 2 || signature.Load() != 2 || cloud.chats.Load() != 1 {
		t.Fatalf("gateway=%d metadata=%d model=%d signature=%d inference=%d", gateway.Load(), metadata.Load(), model.Load(), signature.Load(), cloud.chats.Load())
	}
}

func TestInferenceRetryDoesNotRestartExhaustedPreflight(t *testing.T) {
	var attempts atomic.Int32
	client, _ := fakeClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/attestation/report" || r.URL.Query().Has("model") {
			t.Errorf("unexpected request to %s", r.URL.Path)
		}
		attempts.Add(1)
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusServiceUnavailable)
	}), func(o *InferenceOptions) { o.MaxRetries = 1 })
	_, err := client.Chat.Completions.New(t.Context(), typedChatRequest(), openaioption.WithMaxRetries(2))
	requireCode(t, err, "api.http_status")
	var failure *Error
	if !errors.As(err, &failure) || failure.Details["resource"] != "gateway_attestation" || failure.Details["status"] != 503 {
		t.Fatalf("unexpected preflight error: %+v", failure)
	}
	if attempts.Load() != 2 {
		t.Fatalf("sent %d preflight requests, want 2", attempts.Load())
	}
}
