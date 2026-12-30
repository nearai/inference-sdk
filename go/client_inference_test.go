package nearai

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestInvalidInferenceOptionsBeforeDispatch(t *testing.T) {
	for _, tc := range []struct {
		field   string
		options InferenceOptions
	}{
		{"AttestationTTL", InferenceOptions{AttestationTTL: new(-time.Millisecond)}},
		{"ResponseTTL", InferenceOptions{ResponseTTL: new(-time.Millisecond)}},
		{"SigningAlgo", InferenceOptions{SigningAlgo: "unsupported"}},
		{"SigningAlgo", InferenceOptions{OHTTP: true, SigningAlgo: ECDSA}},
		{"E2EEVersion", InferenceOptions{E2EEVersion: 2}},
		{"ModelKeyMode", InferenceOptions{E2EE: true, E2EEVersion: E2EEVersion3, ModelKeyMode: "ephemeral"}},
		{"ModelKeyMode", InferenceOptions{E2EEVersion: E2EEVersion4, ModelKeyMode: "ephemeral"}},
	} {
		t.Run(tc.field, func(t *testing.T) {
			tc.options.HTTPClient = &http.Client{Transport: cloudTestTransport(func(*http.Request) (*http.Response, error) {
				t.Error("invalid options triggered a request")
				return nil, errors.New("unexpected request")
			})}
			_, clientErr := NewInferenceClient(tc.options)
			errs := []error{clientErr}
			switch tc.field {
			case "SigningAlgo":
				_, err := VerifyDeployment(t.Context(), "canonical/model", testDeploymentOptions(tc.options))
				errs = append(errs, err)
			case "E2EEVersion", "ModelKeyMode":
				_, err := NewChatCompletion(t.Context(), typedChatRequest(), ChatCompletionOptions{
					ClientOptions: tc.options.ClientOptions, E2EE: tc.options.E2EE,
					E2EEVersion: tc.options.E2EEVersion, ModelKeyMode: tc.options.ModelKeyMode,
				})
				errs = append(errs, err)
			}
			for _, err := range errs {
				failure := requireCode(t, err, "api.invalid_input")
				if failure.Details["field"] != tc.field || failure.Details["reason"] != "unsupported_value" || failure.Retryable {
					t.Fatalf("expected invalid field %s, got %+v", tc.field, failure.Details)
				}
				if tc.options.OHTTP && (failure.Details["expected"] != "ed25519 when OHTTP is enabled" || failure.Details["actual"] != "ecdsa") {
					t.Fatalf("unexpected signing requirement: %+v", failure.Details)
				}
			}
		})
	}
}

func TestCancelWhileReadingRequestBody(t *testing.T) {
	for _, path := range []string{"chat/completions", "systemone"} {
		t.Run(path, func(t *testing.T) {
			client, _ := fakeClient(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				t.Errorf("unexpected request to %s", r.URL.Path)
			}), nil)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			reader, writer := io.Pipe()
			defer writer.Close()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, client.BaseURL()+path, reader)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			done := make(chan error, 1)
			go func() {
				_, err := client.HTTPClient().Do(req)
				done <- err
			}()
			// The write returns once the transport has started reading.
			if _, err := io.WriteString(writer, `{"model":`); err != nil {
				t.Fatal(err)
			}
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("expected cancellation, got %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("cancellation did not interrupt the upload")
			}
		})
	}
}

func TestFirstEncryptedChatDefaultsToV4(t *testing.T) {
	f := newFakeCloud(t)
	f.tee = true
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			f.ServeHTTP(w, r)
			return
		}
		f.chats.Add(1)
		if got := r.Header.Get("X-Encryption-Version"); got != "4" {
			t.Errorf("X-Encryption-Version = %q, want 4", got)
		}
		w.WriteHeader(http.StatusBadRequest)
	})
	client, _ := fakeClient(t, handler, func(o *InferenceOptions) {
		o.E2EE = true
		o.E2EEVersion = 0 // Undo the fixture's explicit v3 selection.
	})
	res := openChat(t, client, false)
	defer res.Body.Close()
	if res.StatusCode != http.StatusBadRequest || f.chats.Load() != 1 {
		t.Fatalf("status %d, Chat requests %d", res.StatusCode, f.chats.Load())
	}
	if f.attestations.Load() != 2 || f.modelReports.Load() != 1 {
		t.Fatalf("attestation requests: total %d, model %d", f.attestations.Load(), f.modelReports.Load())
	}
}

func TestClientDoesNotReplayAfterConnectionFailure(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		for _, header := range []string{"Idempotency-Key", "X-Idempotency-Key"} {
			t.Run(fmt.Sprintf("encrypted=%t/%s", encrypted, header), func(t *testing.T) {
				transport := &http.Transport{}
				t.Cleanup(transport.CloseIdleConnections)
				f := newFakeCloud(t)
				f.tee, f.encrypt, f.dropChatAt = encrypted, encrypted, 2
				client, _ := fakeClient(t, f, func(o *InferenceOptions) {
					o.E2EE = encrypted
					o.HTTPClient = &http.Client{Transport: transport}
					o.Headers = http.Header{header: {"completion-key"}}
				})
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if _, err := client.Chat.Completions.New(ctx, typedChatRequest()); err != nil {
					t.Fatal(err)
				}

				var reused atomic.Bool
				ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
					GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused) },
				})
				_, err := client.Chat.Completions.New(ctx, typedChatRequest())

				if !reused.Load() {
					t.Fatal("did not exercise a reused connection")
				}
				if err == nil {
					t.Fatal("connection failure was not propagated")
				}
				if f.chats.Load() != 2 {
					t.Fatalf("completion was replayed: %d requests, want warmup + one failed request", f.chats.Load())
				}
			})
		}
	}
}

func openChat(t *testing.T, client *InferenceClient, stream bool) *http.Response {
	t.Helper()
	input := chatRequest()
	if stream {
		input["stream"] = true
	}
	res, err := client.HTTPClient().Post(client.BaseURL()+"chat/completions", "application/json", bytes.NewReader(fixtureJSON(t, input)))
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestClientPreflightAndSignature(t *testing.T) {
	for _, tee := range []bool{false, true} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("tee=%t/stream=%t", tee, stream), func(t *testing.T) {
				f := newFakeCloud(t)
				f.tee = tee
				f.stream = stream
				c, _ := fakeClient(t, f, nil)
				first, e := c.VerifyDeployment(context.Background(), "canonical/model")
				if e != nil {
					t.Fatal(e)
				}
				original := first.Gateway.Signer
				first.Gateway.Signer = SigningIdentity{}
				second, e := c.VerifyDeployment(context.Background(), "canonical/model")
				if e != nil || !first.VerifiedAt.Equal(second.VerifiedAt) || second.Gateway.Signer != original {
					t.Fatal("cache not reused")
				}
				input := chatRequest()
				input["stream"] = stream
				req, err := http.NewRequest("POST", c.BaseURL()+"chat/completions", bytes.NewReader(fixtureJSON(t, input)))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Authorization", "Bearer wrong")
				req.Header.Set("Api-Key", "wrong")
				req.Header.Set("X-Signing-Algo", "ecdsa")
				req.Header.Set("X-Client-Pub-Key", "stale")
				res, e := c.HTTPClient().Do(req)
				if e != nil {
					t.Fatal(e)
				}
				_, e = io.ReadAll(res.Body)
				res.Body.Close()
				if e != nil {
					t.Fatal(e)
				}
				verified, e := c.VerifyResponse(context.Background(), "chat-1")
				if e != nil {
					t.Fatal(e)
				}
				if verified.ID != "chat-1" {
					t.Fatal("unexpected receipt ID")
				}
				want, expected := "gateway", int32(1)
				if tee {
					want, expected = "provider_tee", 2
				}
				if verified.SignatureKind != want {
					t.Fatal(verified)
				}
				if f.attestations.Load() != expected {
					t.Fatal("preflight cache missed")
				}
			})
		}
	}
}

func TestClientCompressedResponses(t *testing.T) {
	for _, encoding := range []string{"gzip", "br"} {
		for _, stream := range []bool{false, true} {
			t.Run(encoding+"/stream="+fmt.Sprint(stream), func(t *testing.T) {
				f := newFakeCloud(t)
				f.encoding, f.stream = encoding, stream
				c, _ := fakeClient(t, f, nil)
				res := openChat(t, c, stream)
				defer res.Body.Close()
				if _, err := io.ReadAll(res.Body); err != nil {
					t.Fatal(err)
				}
				if res.Header.Get("Content-Encoding") != "" || res.Header.Get("Content-Length") != "" {
					t.Fatal("decoded response retained compressed headers")
				}
				if _, err := c.VerifyResponse(context.Background(), "chat-1"); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestUnconsumedStreamCannotVerify(t *testing.T) {
	for _, encoding := range []string{"", "gzip", "br"} {
		t.Run(encoding, func(t *testing.T) {
			f := newFakeCloud(t)
			f.stream, f.encoding = true, encoding
			c, _ := fakeClient(t, f, nil)
			res := openChat(t, c, true)
			res.Body.Close()
			_, e := c.VerifyResponse(t.Context(), "chat-1")
			requireCode(t, e, "api.completion_not_found")
		})
	}
}

func TestChatReceiptWaitsForEntireTerminalRecord(t *testing.T) {
	for _, complete := range []bool{false, true} {
		t.Run(fmt.Sprintf("complete=%t", complete), func(t *testing.T) {
			f := newFakeCloud(t)
			f.stream = true
			c, _ := fakeClient(t, f, nil)
			res := openChat(t, c, true)
			defer res.Body.Close()
			// Read the terminal event in pieces without asking for EOF.
			var got bytes.Buffer
			end := "data: [D"
			if complete {
				end = "data: [DONE]\r\n\r\n"
			}
			for !bytes.HasSuffix(got.Bytes(), []byte(end)) {
				if _, err := io.CopyN(&got, res.Body, 1); err != nil {
					t.Fatal(err)
				}
			}
			res.Body.Close()
			_, err := c.VerifyResponse(t.Context(), "chat-1")
			if complete {
				if err != nil || f.signatureCalls.Load() != 1 {
					t.Fatalf("complete terminal event: %v, signatures %d", err, f.signatureCalls.Load())
				}
			} else {
				requireCode(t, err, "api.transport_failed")
				if f.signatureCalls.Load() != 0 {
					t.Fatal("verified a partially read terminal event")
				}
			}
		})
	}
}

func TestDoneWithoutIDIsRejectedBeforeExposingIt(t *testing.T) {
	for _, endpoint := range []string{"chat/completions", "responses"} {
		t.Run(endpoint, func(t *testing.T) {
			cloud := newFakeCloud(t)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/"+endpoint {
					cloud.ServeHTTP(w, r)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				payload := `{"id":"late-id"}`
				if endpoint == "responses" {
					payload = `{"response":{"id":"late-id"}}`
				}
				fmt.Fprintf(w, "data: [DONE]\n\ndata: %s\n\n", payload)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}))
			defer server.Close()
			client, err := NewInferenceClient(InferenceOptions{
				ClientOptions:       ClientOptions{APIKey: "test", BaseURL: server.URL + "/v1"},
				DisableTLSBinding:   true,
				GatewayVerification: GatewayVerificationOptions{CPU: CPUVerifiers{Intel: fakeQuote}},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			body, _ := json.Marshal(chatRequest())
			req, _ := http.NewRequestWithContext(ctx, "POST", client.BaseURL()+endpoint, bytes.NewReader(body))
			response, err := client.HTTPClient().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			_, err = response.Body.Read(make([]byte, 64))
			requireCode(t, err, "api.invalid_response")
			_, err = client.VerifyResponse(context.Background(), "late-id")
			requireCode(t, err, "api.completion_not_found")
		})
	}
}

type cancelOnRead struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (r cancelOnRead) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if n > 0 {
		r.cancel()
	}
	return n, err
}

func TestCancelDuringFirstStreamEvent(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f := newFakeCloud(t)
	f.stream = true
	c, _ := fakeClient(t, f, func(o *InferenceOptions) {
		o.HTTPClient = &http.Client{Transport: cloudTestTransport(func(req *http.Request) (*http.Response, error) {
			res, err := f.RoundTrip(req)
			if err == nil && req.Method == http.MethodPost {
				res.Body = cancelOnRead{res.Body, cancel}
			}
			return res, err
		})}
	})
	stream := c.Chat.Completions.NewStreaming(ctx, typedChatRequest())
	defer stream.Close()
	for stream.Next() {
	}
	if !errors.Is(stream.Err(), context.Canceled) {
		t.Fatalf("expected cancellation, got %v", stream.Err())
	}
	_, err := c.VerifyResponse(t.Context(), "chat-1")
	requireCode(t, err, "api.transport_failed")
	if f.signatureCalls.Load() != 0 {
		t.Fatal("requested a signature for an interrupted stream")
	}
}

func TestBufferedChatStreamCancellation(t *testing.T) {
	const event = "data: {\"id\":\"chat-1\",\"choices\":[]}\n\n"
	const wire = event + event + "data: [DONE]\n\n"
	for _, scenario := range []string{"native", "raw", "no-cache", "partial-terminal", "complete"} {
		t.Run(scenario, func(t *testing.T) {
			f := newFakeCloud(t)
			f.stream, f.streamBody = true, wire
			c, _ := fakeClient(t, f, func(o *InferenceOptions) {
				// Buffer the entire response before the caller reads the first event.
				o.HTTPClient = &http.Client{Transport: f}
				if scenario == "no-cache" {
					o.ResponseTTL = new(time.Duration)
				}
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if scenario == "native" {
				stream := c.Chat.Completions.NewStreaming(ctx, typedChatRequest())
				defer stream.Close()
				if !stream.Next() || stream.Current().ID != "chat-1" {
					t.Fatal("missing first event", stream.Err())
				}
				cancel()
				if stream.Next() || !errors.Is(stream.Err(), context.Canceled) {
					t.Fatalf("expected cancellation before second event, got %v", stream.Err())
				}
			} else {
				input := chatRequest()
				input["stream"] = true
				req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL()+"chat/completions", bytes.NewReader(fixtureJSON(t, input)))
				if err != nil {
					t.Fatal(err)
				}
				res, err := c.HTTPClient().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				prefix := event
				switch scenario {
				case "partial-terminal":
					prefix = wire[:len(wire)-1]
				case "complete":
					prefix = wire
				}
				buf := make([]byte, len(prefix))
				if _, err := io.ReadFull(res.Body, buf); err != nil || string(buf) != prefix {
					t.Fatalf("read %q, %v", buf, err)
				}
				cancel()
				want := context.Canceled
				if scenario == "complete" {
					want = io.EOF
				}
				if n, err := res.Body.Read(buf); n != 0 || !errors.Is(err, want) {
					t.Fatalf("after cancellation read %d bytes, %v, want 0, %v", n, err, want)
				}
			}
			_, err := c.VerifyResponse(t.Context(), "chat-1")
			var lookups int32
			switch scenario {
			case "complete":
				lookups = 1
				if err != nil {
					t.Fatal(err)
				}
			case "no-cache":
				requireCode(t, err, "api.completion_not_found")
			default:
				requireCode(t, err, "api.transport_failed")
			}
			if f.chats.Load() != 1 || f.signatureCalls.Load() != lookups {
				t.Fatalf("chat calls %d, signature calls %d", f.chats.Load(), f.signatureCalls.Load())
			}
		})
	}
}

func TestChatCancelsOpenResponseAfterProviderError(t *testing.T) {
	const wire = "data: {\"id\":\"chat-1\",\"choices\":[]}\n\nevent: error\ndata: {\"type\":\"error\",\"error\":{\"message\":\"from-provider\"}}\n\n"
	cloud := newFakeCloud(t)
	var sends atomic.Int32
	cancelled := make(chan struct{})
	c, _ := fakeClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			cloud.ServeHTTP(w, r)
			return
		}
		sends.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, wire)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(cancelled)
	}), func(options *InferenceOptions) { options.MaxRetries = 1 })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	body, _ := json.Marshal(chatRequest())
	req, _ := http.NewRequestWithContext(ctx, "POST", c.BaseURL()+"chat/completions", bytes.NewReader(body))
	response, err := c.HTTPClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	got, err := io.ReadAll(response.Body)
	requireCode(t, err, "api.invalid_response")
	if string(got) != wire {
		t.Fatalf("received %q, want the complete provider error", got)
	}
	select {
	case <-cancelled:
	case <-ctx.Done():
		t.Fatal("upstream remained open after provider error")
	}
	_, err = c.VerifyResponse(ctx, "chat-1")
	requireCode(t, err, "api.invalid_response")
	if sends.Load() != 1 || cloud.signatureCalls.Load() != 0 {
		t.Fatal("provider error replayed inference or fetched a signature")
	}
}

func TestChatStreamErrorsAfterFirstID(t *testing.T) {
	for _, tc := range streamReceiptCases(t, "chat") {
		if tc.Error == "" {
			continue
		}
		t.Run(tc.Name, func(t *testing.T) {
			f := newFakeCloud(t)
			f.tee, f.stream = true, true
			f.streamBody = "data: {\"id\":\"chat-1\",\"choices\":[]}\n\n" + tc.Ending
			c, _ := fakeClient(t, f, nil)
			stream := c.Chat.Completions.NewStreaming(t.Context(), typedChatRequest())
			defer stream.Close()
			if !stream.Next() || stream.Current().ID != "chat-1" {
				t.Fatalf("missing first ID: %v", stream.Err())
			}
			if stream.Next() {
				t.Fatal("unexpected event after the first ID")
			}
			if tc.Name == "stream_error" {
				if err := stream.Err(); err == nil || !strings.Contains(err.Error(), "failed") {
					t.Fatalf("missing provider error: %v", err)
				}
			} else {
				requireCode(t, stream.Err(), tc.Error)
			}
			_, err := c.VerifyResponse(t.Context(), "chat-1")
			requireCode(t, err, tc.Error)
			if f.signatureCalls.Load() != 0 || f.chats.Load() != 1 {
				t.Fatal("invalid stream fetched a signature or replayed inference")
			}
		})
	}
}

func TestInferenceRetryChatStreamReceipt(t *testing.T) {
	const start = "data: {\"id\":\"chat-1\",\"choices\":[]}\n\n"
	for _, tc := range streamReceiptCases(t, "chat") {
		t.Run(tc.Name, func(t *testing.T) {
			for _, e2ee := range []bool{false, true} {
				f := newFakeCloud(t)
				f.tee, f.stream, f.encrypt = true, true, e2ee
				f.streamBody = start + tc.Ending
				c, _ := fakeClient(t, f, func(o *InferenceOptions) { o.E2EE = e2ee; o.MaxRetries = 1 })
				res := openChat(t, c, true)
				visible, readErr := io.ReadAll(res.Body)
				res.Body.Close()
				if bytes.Contains(visible, []byte("data: not-json")) {
					t.Fatal("received an event after the terminal marker")
				}
				receipt, err := c.VerifyResponse(context.Background(), "chat-1")
				if f.chats.Load() != 1 {
					t.Fatalf("sent %d, want 1", f.chats.Load())
				}
				if tc.Error == "" {
					if readErr != nil || err != nil || receipt.ID != "chat-1" || f.signatureCalls.Load() != 1 {
						t.Fatalf("E2EE=%v: read=%v, receipt=%+v, err=%v", e2ee, readErr, receipt, err)
					}
				} else {
					requireCode(t, readErr, tc.Error)
					requireCode(t, err, tc.Error)
					if f.signatureCalls.Load() != 0 {
						t.Fatal("invalid stream fetched a signature")
					}
				}
				_, err = c.VerifyResponse(context.Background(), "other")
				requireCode(t, err, "api.completion_not_found")
			}
		})
	}
}

func TestRequestAuthorityUsesConfiguredEndpoint(t *testing.T) {
	f := newFakeCloud(t)
	c, server := fakeClient(t, f, nil)
	defer server.Close()
	defer c.Close()
	r, _ := http.NewRequest("POST", c.BaseURL()+"chat/completions", strings.NewReader(`{"model":"canonical/model","messages":[]}`))
	f.expectedHost = strings.TrimPrefix(server.URL, "http://")
	r.Host = "other.example"
	r.Header.Set("Accept-Encoding", "gzip")
	// The handler observes the configured authority even when a caller overrides Host.
	original := f.chats.Load()
	res, err := c.HTTPClient().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if f.chats.Load() != original+1 {
		t.Fatal("request not served")
	}
}

func TestV4StreamAfterAuthenticatedID(t *testing.T) {
	for _, tc := range streamReceiptCases(t, "chat_v4") {
		t.Run(tc.Name, func(t *testing.T) { testV4Stream(t, tc) })
	}
}

func v4StreamHandler(t *testing.T, f *fakeCloud, tc streamReceiptCase) http.Handler {
	t.Helper()
	key := keyFromHexSecret(t, Ed25519, hex.EncodeToString(f.priv.Seed()), f.a.SigningPublicKey)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			f.ServeHTTP(w, r)
			return
		}
		f.chats.Add(1)
		requestBody, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		var req struct {
			Encrypted string `json:"encrypted_request"`
		}
		if err := json.Unmarshal(requestBody, &req); err != nil {
			t.Error(err)
			return
		}
		pub := r.Header.Get("X-Client-Pub-Key")
		aad, err := buildV4RequestAAD(Ed25519, pub, r.URL.Path, "canonical/model", true)
		if err != nil {
			t.Error(err)
			return
		}
		frame, secret, err := decryptBytesWithAADAndSharedSecret(req.Encrypted, key, aad)
		if err != nil {
			t.Error(err)
			return
		}
		_, nonce, _, err := decodeV4RequestFrame(frame)
		if err != nil {
			t.Error(err)
			return
		}
		chunk, err := encryptV4Blob(map[string]any{"id": "chat-1", "choices": []any{}}, Ed25519, pub, secret, nonce, [16]byte{}, r.URL.Path, true, e2eeV4FrameKindStreamEvent, 0, false)
		if err != nil {
			t.Error(err)
			return
		}
		var wire bytes.Buffer
		fmt.Fprintf(&wire, "data: {\"encrypted_event\":%q}\n\n", chunk)
		if tc.Event == nil {
			wire.WriteString("data: \xff\n\n")
		} else {
			event, err := encryptV4Blob(tc.Event, Ed25519, pub, secret, nonce, [16]byte{}, r.URL.Path, true, e2eeV4FrameKindStreamEvent, 1, false)
			if err != nil {
				t.Error(err)
				return
			}
			end, err := encryptV4Blob(map[string]any{"chunk_count": 2}, Ed25519, pub, secret, nonce, [16]byte{}, r.URL.Path, true, e2eeV4FrameKindStreamEnd, 2, true)
			if err != nil {
				t.Error(err)
				return
			}
			fmt.Fprintf(&wire, "data: {\"encrypted_event\":%q}\n\ndata: {\"encrypted_end\":%q}\n\ndata: [DONE]\n\n", event, end)
		}
		f.mu.Lock()
		f.signatures["chat-1"] = f.completionSignature(requestBody, wire.Bytes(), !f.gatewayReceipt)
		f.mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		w.Write(wire.Bytes())
	})
}

func testV4Stream(t *testing.T, tc streamReceiptCase) {
	f := newFakeCloud(t)
	f.tee = true
	c, _ := fakeClient(t, v4StreamHandler(t, f, tc), func(o *InferenceOptions) {
		o.E2EE = true
		o.E2EEVersion = E2EEVersion4
		o.MaxRetries = 1
	})
	res := openChat(t, c, true)
	defer res.Body.Close()
	visible, err := io.ReadAll(res.Body)
	want := "data: {\"choices\":[],\"id\":\"chat-1\"}\n\n"
	if tc.Error == "" || tc.Name == "provider_error" {
		second, marshalErr := json.Marshal(tc.Event)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		want += "data: " + string(second) + "\n\n"
	}
	if tc.Error == "" {
		want += "data: [DONE]\n\n"
	}
	if string(visible) != want {
		t.Fatalf("visible stream = %q, want %q, read error = %v", visible, want, err)
	}
	receipt, verifyErr := c.VerifyResponse(t.Context(), "chat-1")
	if tc.Error == "" {
		if err != nil || verifyErr != nil || receipt.ID != "chat-1" || f.signatureCalls.Load() != 1 {
			t.Fatalf("read=%v, receipt=%+v, err=%v, signatures=%d", err, receipt, verifyErr, f.signatureCalls.Load())
		}
	} else {
		requireCode(t, err, tc.Error)
		requireCode(t, verifyErr, tc.Error)
		if f.signatureCalls.Load() != 0 {
			t.Fatal("invalid stream fetched a signature")
		}
	}
	_, err = c.VerifyResponse(t.Context(), "other")
	requireCode(t, err, "api.completion_not_found")
	if f.chats.Load() != 1 {
		t.Fatal("stream replayed inference")
	}
}
