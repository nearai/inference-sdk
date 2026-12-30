package nearai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestPQReceiptRetryAfterBudget(t *testing.T) {
	for _, tc := range []struct {
		delay string
		want  int
	}{{"120", 3}, {"121", 1}} {
		t.Run(tc.delay, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				calls := 0
				api, err := newCloudAPI(ClientOptions{HTTPClient: &http.Client{Transport: cloudTestTransport(func(*http.Request) (*http.Response, error) {
					calls++
					time.Sleep(100 * time.Millisecond)
					return &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {tc.delay}}, Body: http.NoBody}, nil
				})}})
				if err != nil {
					t.Fatal(err)
				}
				record := &responseRecord{
					responseCapture: &responseCapture{original: ModelResponseContext{EndpointPath: "/v1/chat/completions"}},
					binding:         &receiptBinding{api: api, algo: MLDSA65},
				}
				start := time.Now()
				_, err = record.verify(t.Context(), "r.1", t.Context())
				requireCode(t, err, "api.completion_signature_unavailable")
				wait := time.Duration(tc.want-1) * 120 * time.Second
				if calls != tc.want || time.Since(start) != wait+time.Duration(tc.want)*100*time.Millisecond {
					t.Fatalf("sent %d requests in %v", calls, time.Since(start))
				}
			})
		})
	}
}

func TestVerificationReleasesCapturedBodies(t *testing.T) {
	for _, tc := range []struct {
		name                string
		tee, stream, tamper bool
	}{
		{name: "gateway"},
		{name: "model-stream", tee: true, stream: true},
		{name: "invalid-signature", tamper: true},
	} {
		run := func(t *testing.T) {
			f := newFakeCloud(t)
			f.tee, f.stream, f.tamper = tc.tee, tc.stream, tc.tamper
			options := f.options()
			options.ResponseTTL = new(500 * time.Millisecond)
			c, err := NewInferenceClient(options)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if tc.stream {
				res := openChat(t, c, true)
				defer res.Body.Close()
				if _, err := io.Copy(io.Discard, res.Body); err != nil {
					t.Fatal(err)
				}
			} else if _, err := c.Chat.Completions.New(t.Context(), typedChatRequest()); err != nil {
				t.Fatal(err)
			}
			time.Sleep(250 * time.Millisecond)
			first, firstErr := c.VerifyResponse(t.Context(), "chat-1")
			second, secondErr := c.VerifyResponse(t.Context(), "chat-1")
			if tc.tamper {
				requireCode(t, firstErr, "signature.payload_mismatch")
				requireCode(t, secondErr, "signature.payload_mismatch")
			} else if firstErr != nil || secondErr != nil || first.ID != "chat-1" || !reflect.DeepEqual(first, second) {
				t.Fatalf("receipt mismatch: %v, %v", firstErr, secondErr)
			}
			if f.signatureCalls.Load() != 1 || f.chats.Load() != 1 {
				t.Fatal("repeated verification sent another request")
			}
			c.mu.Lock()
			record := c.responses["chat-1"]
			released := record != nil && record.request == nil && record.response == nil && record.binding == nil
			c.mu.Unlock()
			if !released {
				t.Fatal("terminal record retained captured bodies")
			}
			// Verification must not renew the TTL, even before the first cleanup tick.
			time.Sleep(250 * time.Millisecond)
			_, err = c.VerifyResponse(t.Context(), "chat-1")
			requireCode(t, err, "api.completion_not_found")
		}
		t.Run(tc.name, func(t *testing.T) { synctest.Test(t, run) })
	}
}

func TestClearResponseCachePreservesSession(t *testing.T) {
	for _, tee := range []bool{false, true} {
		t.Run(fmt.Sprintf("tee=%t", tee), func(t *testing.T) {
			f := newFakeCloud(t)
			f.tee = tee
			c, _ := fakeClient(t, f, nil)
			ctx := context.Background()
			if _, err := c.Chat.Completions.New(ctx, typedChatRequest()); err != nil {
				t.Fatal(err)
			}
			if _, err := c.VerifyResponse(ctx, "chat-1"); err != nil {
				t.Fatal(err)
			}
			attestations := f.attestations.Load()
			c.ClearResponseCache()
			c.ClearResponseCache()
			_, err := c.VerifyResponse(ctx, "chat-1")
			requireCode(t, err, "api.completion_not_found")
			if _, err := c.Chat.Completions.New(ctx, typedChatRequest()); err != nil {
				t.Fatal(err)
			}
			if _, err := c.VerifyResponse(ctx, "chat-2"); err != nil {
				t.Fatal(err)
			}
			if f.attestations.Load() != attestations {
				t.Fatal("clearing responses discarded the attestation session")
			}
		})
	}
}

func TestClearResponseCacheWhileReadingRequest(t *testing.T) {
	f := newFakeCloud(t)
	c, _ := fakeClient(t, f, nil)
	body, err := json.Marshal(chatRequest())
	if err != nil {
		t.Fatal(err)
	}
	reader, writer := io.Pipe()
	defer reader.Close()
	go func() {
		defer writer.Close()
		// The first write returns only after RoundTrip has started reading.
		if _, err := writer.Write(body[:1]); err != nil {
			return
		}
		c.ClearResponseCache()
		_, _ = writer.Write(body[1:])
	}()
	res, err := c.HTTPClient().Post(c.BaseURL()+"chat/completions", "application/json", reader)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if _, err := io.Copy(io.Discard, res.Body); err != nil {
		t.Fatal(err)
	}
	_, err = c.VerifyResponse(context.Background(), "chat-1")
	requireCode(t, err, "api.completion_not_found")
	if f.chats.Load() != 1 || f.signatureCalls.Load() != 0 {
		t.Fatalf("chat calls %d, signature calls %d", f.chats.Load(), f.signatureCalls.Load())
	}
}

func TestClearResponseCacheDuringStream(t *testing.T) {
	for _, endpoint := range []string{"chat/completions", "responses"} {
		t.Run(endpoint, func(t *testing.T) {
			var c *InferenceClient
			var request any
			id := "chat-1"
			if endpoint == "responses" {
				c, _ = responsesClient(t, true, nil)
				request, id = responseInput(true), "resp_fixture"
			} else {
				f := newFakeCloud(t)
				f.stream = true
				c, _ = fakeClient(t, f, nil)
				request = chatRequest()
			}
			body, _ := json.Marshal(request)
			req, _ := http.NewRequest("POST", c.BaseURL()+endpoint, bytes.NewReader(body))
			response, err := c.HTTPClient().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if _, err := io.ReadFull(response.Body, make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			c.ClearResponseCache()
			if _, err := io.Copy(io.Discard, response.Body); err != nil {
				t.Fatal(err)
			}
			_, err = c.VerifyResponse(context.Background(), id)
			requireCode(t, err, "api.completion_not_found")
		})
	}
}

func TestVerificationRetriesTransientSignatureStatus(t *testing.T) {
	for _, status := range []int{404, 425, 200} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			f := newFakeCloud(t)
			c, _ := fakeClient(t, f, nil)
			if _, err := c.Chat.Completions.New(context.Background(), typedChatRequest()); err != nil {
				t.Fatal(err)
			}
			if status == 200 {
				f.unavailable.Store(true)
			} else {
				f.signatureStatus.Store(int32(status))
			}
			_, err := c.VerifyResponse(context.Background(), "chat-1")
			if status == 200 {
				requireCode(t, err, "api.completion_signature_unavailable")
			} else {
				requireCode(t, err, "api.http_status")
				if sdk, ok := err.(*Error); !ok || !sdk.Retryable {
					t.Fatalf("expected retryable error: %v", err)
				}
			}
			f.signatureStatus.Store(0)
			f.unavailable.Store(false)
			if _, err := c.VerifyResponse(context.Background(), "chat-1"); err != nil {
				t.Fatal(err)
			}
			if f.signatureCalls.Load() != 2 || f.chats.Load() != 1 {
				t.Fatal("expected two signature requests and one inference request")
			}
		})
	}
}

func TestSharedResponseVerificationCancellation(t *testing.T) {
	f := newFakeCloud(t)
	wait := make(chan struct{})
	release := sync.OnceFunc(func() { close(wait) })
	defer release()
	f.signatureWait = wait
	c, _ := fakeClient(t, f, nil)
	if _, err := c.Chat.Completions.New(context.Background(), typedChatRequest()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := make(chan error, 1)
	go func() { _, err := c.VerifyResponse(ctx, "chat-1"); first <- err }()
	deadline := time.Now().Add(time.Second)
	for f.signatureCalls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if f.signatureCalls.Load() != 1 {
		t.Fatal("signature lookup did not start")
	}
	second := make(chan error, 1)
	go func() { _, err := c.VerifyResponse(context.Background(), "chat-1"); second <- err }()
	cancel()
	if err := <-first; err != context.Canceled {
		t.Fatal(err)
	}
	release()
	if err := <-second; err != nil {
		t.Fatal(err)
	}
	if f.signatureCalls.Load() != 1 {
		t.Fatal("shared verification fetched the signature again")
	}
}
