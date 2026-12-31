package nearai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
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
	Routes []struct {
		Endpoint string
		Stream   bool
	} `json:"routes"`
	SendCounts []struct {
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

func TestSystemOneRejectsNegativeRetriesBeforePreflight(t *testing.T) {
	client, _ := fakeClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request to %s", r.URL.Path)
		w.WriteHeader(http.StatusBadRequest)
	}), nil)
	ctx := WithMaxRetries(t.Context(), -1)
	_, current := client.SystemOne(ctx, systemOneRequest())
	_, legacy := client.CreateSystemOne(ctx, systemOneRequest())
	requireCode(t, current, "api.invalid_input")
	requireCode(t, legacy, "api.invalid_input")
}

func TestInferenceRetrySendCount(t *testing.T) {
	cases := loadRetryCases(t)
	for _, route := range cases.Routes {
		path := route.Endpoint
		for _, tc := range cases.SendCounts {
			t.Run(fmt.Sprintf("%s/stream=%t/%d_sends", path, route.Stream, tc.Sends), func(t *testing.T) {
				f := newFakeCloud(t)
				var calls atomic.Int32
				h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/v1/"+path {
						calls.Add(1)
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
					if route.Stream {
						err = streamStartError(t, client.Chat.Completions.NewStreaming(ctx, typedChatRequest(), opts...))
					} else {
						_, err = client.Chat.Completions.New(ctx, typedChatRequest(), opts...)
					}
				case "embeddings":
					_, err = client.Embeddings.New(ctx, EmbeddingNewParams{
						Model: "canonical/model",
						Input: openai.EmbeddingNewParamsInputUnion{OfString: openai.String("hello")},
					}, opts...)
				case "images/generations":
					_, err = client.Images.Generate(ctx, imageParams(), opts...)
				case "responses":
					opts = append(opts, openaioption.WithRequestBody("application/json", fixtureJSON(t, responseInput(route.Stream))))
					if route.Stream {
						err = streamStartError(t, client.Responses.NewStreaming(ctx, ResponsesNewParams{}, opts...))
					} else {
						_, err = client.Responses.New(ctx, ResponsesNewParams{}, opts...)
					}
				case "messages":
					antOpts = append(antOpts, antoption.WithRequestBody("application/json", fixtureJSON(t, messageInput(route.Stream))))
					if route.Stream {
						err = streamStartError(t, client.Messages.NewStreaming(ctx, MessagesNewParams{}, antOpts...))
					} else {
						_, err = client.Messages.New(ctx, MessagesNewParams{}, antOpts...)
					}
				case "systemone":
					if tc.Request != nil {
						ctx = WithMaxRetries(ctx, *tc.Request)
					}
					_, err = client.SystemOne(ctx, systemOneRequest())
				}
				requireInferenceHTTPStatus(t, err, 503)
				if int(calls.Load()) != tc.Sends {
					t.Fatalf("sent %d, want %d; error %v", calls.Load(), tc.Sends, err)
				}
			})
		}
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
func streamStartError(t *testing.T, s interface {
	Next() bool
	Err() error
	Close() error
}) error {
	t.Helper()
	defer s.Close()
	if s.Next() {
		t.Fatal("unexpected stream event")
	}
	return s.Err()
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
	for _, timeout := range []bool{false, true} {
		t.Run(fmt.Sprintf("timeout=%t", timeout), func(t *testing.T) {
			release := make(chan struct{})
			defer close(release)
			f := newFakeCloud(t)
			var sends atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/chat/completions" && sends.Add(1) == 1 {
					if timeout {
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
			if err != nil {
				t.Fatal(err)
			}
			if _, err = client.VerifyResponse(t.Context(), result.ID); err != nil {
				t.Fatal(err)
			}
			if sends.Load() != 2 {
				t.Fatalf("sent %d, want 2", sends.Load())
			}
		})
	}
}

func TestInferenceRetryServerDelayAndExponentialBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := inferenceClient{ctx: t.Context(), options: InferenceOptions{MaxRetries: 3}}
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
	f := newFakeCloud(t)
	f.tee, f.encrypt = true, true
	f.streamBody = `{"id":"chat-1","choices":[{"message":{"content":"invalid"}}]}`
	client, _ := fakeClient(t, f, func(o *InferenceOptions) { o.E2EE = true; o.MaxRetries = 2 })
	_, err := client.Chat.Completions.New(t.Context(), typedChatRequest())
	requireCode(t, err, "e2ee.decryption_failed")
	_, err = client.VerifyResponse(t.Context(), "chat-1")
	requireCode(t, err, "api.completion_not_found")
	if f.chats.Load() != 1 {
		t.Fatalf("sent %d, want 1", f.chats.Load())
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
