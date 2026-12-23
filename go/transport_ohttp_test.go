package nearai

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOHTTPDoesNotReplayAfterConnectionFailure(t *testing.T) {
	for _, header := range []string{"Idempotency-Key", "X-Idempotency-Key"} {
		t.Run(header, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				_, _ = io.Copy(io.Discard, r.Body)
				if r.Header.Get(header) != "completion-key" {
					t.Error("idempotency header was not forwarded")
				}
				if requests.Add(1) == 1 {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					_ = conn.Close()
					return
				}
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
			defer server.Close()
			base := &http.Transport{}
			defer base.CloseIdleConnections()
			client := &http.Client{Transport: base, Timeout: 5 * time.Second}
			warmup, err := client.Get(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			warmup.Body.Close()
			config := newTestOHTTPRelay(t).config
			transport, err := NewOHTTPTransport(config, server.URL, base, []string{header})
			if err != nil {
				t.Fatal(err)
			}

			var reused atomic.Bool
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
				GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused) },
			})
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/v1/chat/completions", strings.NewReader(`{"model":"test"}`))
			req.Header.Set(header, "completion-key")
			_, err = transport.RoundTrip(req)

			if !reused.Load() {
				t.Fatal("did not exercise a reused connection")
			}
			if err == nil || requests.Load() != 1 {
				t.Fatalf("requests=%d, error=%v; want one failed request", requests.Load(), err)
			}
		})
	}
}

type relayCase struct {
	name, method  string
	encoding      string
	path, fixture string
	status        int
	length        string
	empty         bool
	informational int
}

func TestOHTTPWireRoundtripAndFinalAuthentication(t *testing.T) {
	relay := newTestOHTTPRelay(t)
	for _, tc := range []relayCase{
		{name: "stream", method: "POST", status: 200},
		{name: "fixed-length", method: "POST", status: 200, length: "48"},
		{name: "head", method: "HEAD", status: 200, length: "999", empty: true},
	} {
		for _, framing := range []byte{1, 3} {
			variants := []string{"ok", "corrupt final", "omit final", "truncate", "bad padding"}
			if !tc.empty {
				variants = append(variants, "wrong length")
			}
			for _, fault := range variants {
				t.Run(strconv.Itoa(int(framing))+"/"+tc.name+"/"+fault, func(t *testing.T) {
					checkRelayResponse(t, relay, tc, framing, fault)
				})
			}
		}
	}
}

func TestOHTTPResponseFormats(t *testing.T) {
	relay := newTestOHTTPRelay(t)
	for _, tc := range []relayCase{
		{name: "gzip", method: "POST", status: 200, encoding: "gzip"},
		{name: "brotli", method: "POST", status: 200, encoding: "br"},
		{name: "responses", method: "POST", status: 200, path: "/v1/responses", fixture: "../test-fixtures/responses/response.sse"},
		{name: "messages", method: "POST", status: 200, path: "/v1/messages", fixture: "../test-fixtures/messages/message.sse"},
		{name: "32 informational", method: "POST", status: 200, informational: 32},
		{name: "33 informational", method: "POST", status: 200, informational: 33},
		{name: "204", method: "GET", status: 204, empty: true},
		{name: "205", method: "GET", status: 205, empty: true},
		{name: "304", method: "GET", status: 304, empty: true, length: "999"},
		{name: "content-length-zero", method: "GET", status: 200, empty: true, length: "0"},
		{name: "empty-without-content-length", method: "GET", status: 200, empty: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkRelayResponse(t, relay, tc, 3, "ok")
			if tc.empty {
				checkRelayResponse(t, relay, tc, 3, "corrupt final")
			}
		})
	}
}

func checkRelayResponse(t *testing.T, relay testOHTTPRelay, scenario relayCase, framing byte, variant string) {
	t.Helper()
	path := scenario.path
	if path == "" {
		path = "/v1/chat/completions"
	}
	reply := []byte("data: {\"id\":\"test\",\"choices\":[]}\n\ndata: [DONE]\n\n")
	if scenario.fixture != "" {
		data, err := os.ReadFile(scenario.fixture)
		if err != nil {
			t.Fatal(err)
		}
		reply = data
	}
	if scenario.empty {
		reply = nil
	}
	plaintext := scenario.response(framing, reply, variant)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		if r.URL.Path != "/ohttp" || r.Header.Get("Authorization") != "Bearer relay" {
			t.Error("incorrect outer request")
		}
		if r.Header.Get("X-Client-Pub-Key") != "" || r.Header.Get("X-Key-Mode") != "" || bytes.Contains(wire, []byte("sensitive")) {
			t.Error("private request data exposed to relay")
		}
		inner, exchange := relay.open(t, wire)
		if inner == nil || exchange == nil {
			return
		}
		checkInnerRequest(t, inner, scenario.method, r.Host, path)
		w.Header().Set("Content-Type", "message/ohttp-chunked-res")
		writeEncodedResponse(t, w, exchange.seal(t, plaintext, variant), scenario.encoding)
	}))
	defer server.Close()
	transport, e := NewOHTTPTransport(relay.config, server.URL, nil, []string{"X-Client-Pub-Key", "X-Key-Mode"})
	if e != nil {
		t.Fatal(e)
	}
	req, _ := http.NewRequest(scenario.method, server.URL+path, strings.NewReader("sensitive"))
	req.Host = "other.example"
	req.Header["Host"] = []string{"other.example"}
	req.Header["hOsT"] = []string{"another.example"}
	req.Header.Set("Authorization", "Bearer relay")
	req.Header.Set("X-Client-Pub-Key", "private-header")
	req.Header.Set("X-Key-Mode", "ephemeral")
	response, e := transport.RoundTrip(req)
	if e != nil {
		if variant == "ok" && scenario.informational <= 32 {
			t.Fatal(e)
		}
		requireCode(t, e, "ohttp.decryption_failed")
		return
	}
	defer response.Body.Close()
	if scenario.informational > 32 {
		t.Fatal("excess informational responses accepted")
	}
	if scenario.empty {
		if variant != "ok" {
			t.Fatal("unauthenticated empty response returned successfully")
		}
		if response.StatusCode != scenario.status || response.ContentLength != 0 || response.Body != http.NoBody {
			t.Fatalf("expected authenticated empty response, got status=%d length=%d body=%T", response.StatusCode, response.ContentLength, response.Body)
		}
		// Callers may inspect status and close without reading a body.
		return
	}
	var body []byte
	if scenario.name == "fixed-length" {
		body = make([]byte, len(reply))
		_, e = io.ReadFull(response.Body, body)
	} else {
		body, e = io.ReadAll(response.Body)
	}
	if variant == "ok" {
		if e != nil || !bytes.Equal(body, reply) {
			t.Fatalf("%s %v", body, e)
		}
	} else if e == nil {
		t.Fatal("invalid encrypted response accepted")
	}
}

func checkInnerRequest(t *testing.T, inner *http.Request, method, host, path string) {
	t.Helper()
	if inner.Method != method || inner.URL.Scheme != "http" || inner.Host != host || inner.URL.RequestURI() != path {
		t.Errorf("unexpected request: %s %s", inner.Method, inner.URL)
	}
	if len(inner.Header.Values("Host")) != 0 || inner.Header.Get("X-Client-Pub-Key") != "private-header" || inner.Header.Get("X-Key-Mode") != "ephemeral" {
		t.Error("incorrect inner headers")
	}
	body, err := io.ReadAll(inner.Body)
	if err != nil || string(body) != "sensitive" {
		t.Error("body mismatch")
	}
}

func (scenario relayCase) response(framing byte, reply []byte, variant string) []byte {
	fields := append(serverVector([]byte("content-type")), serverVector([]byte("text/event-stream"))...)
	if scenario.length != "" {
		fields = append(fields, serverVector([]byte("content-length"))...)
		fields = append(fields, serverVector([]byte(scenario.length))...)
	}
	if variant == "wrong length" {
		fields = append(fields, serverVector([]byte("content-length"))...)
		fields = append(fields, serverVector([]byte("999"))...)
	}
	plaintext := testBHTTPResponse(framing, scenario.status, scenario.informational, fields, reply)
	if variant == "bad padding" {
		plaintext = append(plaintext, 1)
	}
	return plaintext
}

func TestTruncatedOHTTPAfterDoneRejectsChatReceipt(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run("e2ee="+strconv.FormatBool(encrypted), func(t *testing.T) {
			cloud := newFakeCloud(t)
			cloud.tee, cloud.stream, cloud.encrypt = true, true, encrypted
			client, _ := fakeClient(t, testOHTTPHandler(t, cloud, cloud, true), func(o *InferenceOptions) {
				o.OHTTP, o.E2EE = true, encrypted
			})
			stream := client.Chat.Completions.NewStreaming(t.Context(), typedChatRequest())
			defer stream.Close()
			if !stream.Next() || stream.Current().ID != "chat-1" {
				t.Fatalf("missing initial Chat event: %v", stream.Err())
			}
			if choices := stream.Current().Choices; len(choices) != 1 || choices[0].Delta.Content != "answer" {
				t.Fatal("missing initial Chat content")
			}
			if stream.Next() {
				t.Fatal("unexpected event after the first ID")
			}
			requireCode(t, stream.Err(), "ohttp.decryption_failed")
			_, err := client.VerifyResponse(t.Context(), "chat-1")
			requireCode(t, err, "ohttp.decryption_failed")
			if cloud.signatureCalls.Load() != 0 || cloud.chats.Load() != 1 {
				t.Fatal("truncated stream triggered verification or replay")
			}
		})
	}
}

func TestVarintBoundaries(t *testing.T) {
	for _, n := range []uint64{0, 63, 64, 16383, 16384, 1<<30 - 1, 1 << 30, 1 << 40} {
		v, e := readVarint(bufio.NewReader(bytes.NewReader(varint(n))), false)
		if e != nil || v != n {
			t.Fatalf("%d %d %v", n, v, e)
		}
	}
}

func TestBHTTPMultipleConnectionFields(t *testing.T) {
	req, err := http.NewRequest("POST", "https://example.com/chat/completions", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header = http.Header{
		"Connection":   {"Foo", "Bar"},
		"Foo":          {"first-hop-secret"},
		"Bar":          {"second-hop-secret"},
		"X-End-To-End": {"retained"},
	}
	encoded, err := encodeBHTTPRequest(req, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte("hop-secret")) || !bytes.Contains(encoded, []byte("retained")) {
		t.Fatalf("incorrect connection header filtering: %q", encoded)
	}
}

func TestOHTTPInvalidBaseURL(t *testing.T) {
	raw, err := os.ReadFile("../test-fixtures/cloud-api-inputs.json")
	if err != nil {
		t.Fatal(err)
	}
	var inputs struct {
		BaseURLs []string `json:"invalid_base_urls"`
	}
	if err := json.Unmarshal(raw, &inputs); err != nil {
		t.Fatal(err)
	}
	config := newTestOHTTPRelay(t).config
	for _, baseURL := range append(inputs.BaseURLs, "") {
		t.Run(baseURL, func(t *testing.T) {
			_, err := NewOHTTPTransport(config, baseURL, nil, nil)
			requireCode(t, err, "api.invalid_input")
			var sdk *Error
			if !errors.As(err, &sdk) || sdk.Details["field"] != "BaseURL" || sdk.Details["reason"] != "invalid_url" {
				t.Fatalf("invalid base URL error: %#v", sdk)
			}
		})
	}
}

func TestOHTTPTransportContract(t *testing.T) {
	raw, err := os.ReadFile("../test-fixtures/ohttp-transport.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct {
		InvalidConfigs []struct{ Name, Hex string }
		RelayStatuses  []struct {
			Status    int
			Hint      string
			Retryable bool
		}
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	const baseURL = "https://gateway.example/v1/"
	never := cloudTestTransport(func(*http.Request) (*http.Response, error) {
		t.Fatal("unexpected relay request")
		return nil, nil
	})
	for _, tc := range cases.InvalidConfigs {
		t.Run(tc.Name, func(t *testing.T) {
			config, err := hex.DecodeString(tc.Hex)
			if err != nil {
				t.Fatal(err)
			}
			_, err = NewOHTTPTransport(config, baseURL, never, nil)
			requireCode(t, err, "ohttp.key_config_invalid")
		})
	}
	config := newTestOHTTPRelay(t).config
	for _, tc := range cases.RelayStatuses {
		t.Run(strconv.Itoa(tc.Status)+"/"+tc.Hint, func(t *testing.T) {
			requests := 0
			transport, err := NewOHTTPTransport(config, baseURL, cloudTestTransport(func(*http.Request) (*http.Response, error) {
				requests++
				headers := http.Header{"Location": {"https://elsewhere.example"}}
				if tc.Hint != "" {
					headers.Set("x-should-retry", tc.Hint)
				}
				return &http.Response{StatusCode: tc.Status, Body: http.NoBody, Header: headers}, nil
			}), nil)
			if err != nil {
				t.Fatal(err)
			}
			req, _ := http.NewRequest("GET", baseURL+"models", nil)
			_, err = transport.RoundTrip(req)
			requireCode(t, err, "api.http_status")
			var sdk *Error
			if !errors.As(err, &sdk) || sdk.Details["resource"] != "ohttp" || sdk.Details["status"] != tc.Status || sdk.Retryable != tc.Retryable || requests != 1 {
				t.Fatalf("relay error %#v, requests %d", sdk, requests)
			}
		})
	}
	t.Run("reject before transport", func(t *testing.T) {
		clear(config[3:35])
		transport, err := NewOHTTPTransport(config, baseURL, never, nil)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest("GET", "https://elsewhere.example/data", nil)
		_, err = transport.RoundTrip(req)
		requireCode(t, err, "api.invalid_input")
		req, _ = http.NewRequest("GET", baseURL+"models", nil)
		_, err = transport.RoundTrip(req)
		requireCode(t, err, "ohttp.encryption_failed")
	})
}
