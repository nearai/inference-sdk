package nearai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	nearopenai "github.com/nearai/inference-sdk/go/openai"
	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/option"
)

type responsesFixture struct {
	cloud                       *fakeCloud
	raw                         []byte
	streaming, tamper, provider bool
	status                      int
}

func (f *responsesFixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v1/responses" {
		f.cloud.ServeHTTP(w, r)
		return
	}
	f.cloud.chats.Add(1)
	if f.cloud.attestations.Load() == 0 {
		f.cloud.t.Error("request sent before preflight")
	}
	if r.Header.Get("Authorization") != "Bearer test" || r.Header.Get(NoAliasingHeader) != "true" || r.Header.Get("X-Client-Pub-Key") != "" {
		f.cloud.t.Error("incorrect inference headers")
	}
	body, _ := io.ReadAll(r.Body)
	var request map[string]any
	json.Unmarshal(body, &request)
	items := request["input"].([]any)
	if items[1].(map[string]any)["type"] != "function_call_output" {
		f.cloud.t.Error("replay input not preserved")
	}
	sig := f.cloud.completionSignature(body, f.raw, f.provider)
	f.cloud.mu.Lock()
	f.cloud.signatures["resp_fixture"] = sig
	f.cloud.mu.Unlock()
	visible := f.raw
	if f.tamper {
		visible = bytes.ReplaceAll(visible, []byte("Original"), []byte("Tampered"))
	}
	writeChunkedResponse(w, visible, f.streaming, f.status)
}

func responseInput(streaming bool) map[string]any {
	return map[string]any{"model": "canonical/model", "store": false, "stream": streaming, "input": []any{
		map[string]any{"type": "function_call", "call_id": "prior", "name": "weather", "arguments": "{}"},
		map[string]any{"type": "function_call_output", "call_id": "prior", "output": "{\"temperature\":20}"},
	}}
}
func responsesClient(t *testing.T, streaming bool, modify func(*InferenceOptions)) (*InferenceClient, *responsesFixture) {
	t.Helper()
	path := "testdata/responses/response.json"
	if streaming {
		path = "testdata/responses/response.sse"
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	cloud := newFakeCloud(t)
	cloud.tee = true
	f := &responsesFixture{cloud: cloud, raw: raw, streaming: streaming}
	c, _ := fakeClient(t, f, modify)
	return c, f
}
func sendResponse(t *testing.T, c *InferenceClient, streaming bool) ([]byte, error) {
	t.Helper()
	if !streaming {
		result, err := c.Responses.New(context.Background(), nearopenai.ResponsesNewParams{}, option.WithRequestBody("application/json", fixtureJSON(t, responseInput(false))))
		if err != nil {
			return nil, err
		}
		return []byte(result.RawJSON()), nil
	}
	res, e := openResponseStream(c)
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	return io.ReadAll(res.Body)
}
func openResponseStream(c *InferenceClient) (*http.Response, error) {
	body, _ := json.Marshal(responseInput(true))
	req, _ := http.NewRequest("POST", c.BaseURL()+"responses", bytes.NewReader(body))
	return c.HTTPClient().Do(req)
}
func TestResponsesClearResponseCache(t *testing.T) {
	c, _ := responsesClient(t, false, nil)
	for i := 0; i < 2; i++ {
		if _, err := sendResponse(t, c, false); err != nil {
			t.Fatal(err)
		}
		if _, err := c.VerifyResponse(context.Background(), "resp_fixture"); err != nil {
			t.Fatal(err)
		}
		c.ClearResponseCache()
		_, err := c.VerifyResponse(context.Background(), "resp_fixture")
		requireCode(t, err, "api.completion_not_found")
	}
}

func TestResponsesExactGatewayReceipts(t *testing.T) {
	for _, tc := range []struct {
		name      string
		streaming bool
		algo      SigningAlgo
	}{
		{"json", false, Ed25519},
		{"sse", true, ECDSA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f := responsesClient(t, tc.streaming, func(o *InferenceOptions) { o.SigningAlgo = tc.algo })
			if tc.algo == ECDSA {
				f.cloud.useECDSA()
			}
			body, e := sendResponse(t, c, tc.streaming)
			if e != nil {
				t.Fatal(e)
			}
			expected := f.raw
			if tc.streaming {
				expected, _, _ = bytes.Cut(expected, []byte("data: [DONE]"))
			} else {
				expected = bytes.TrimSpace(expected)
			}
			if !bytes.Equal(body, expected) {
				t.Fatal("response bytes changed")
			}
			receipt, e := c.VerifyResponse(context.Background(), "resp_fixture")
			if e != nil {
				t.Fatal(e)
			}
			if receipt.SignatureKind != "gateway" || receipt.Signature.SignedText == "" || receipt.Signature.Signer.SigningAlgo != tc.algo {
				t.Fatal("wrong receipt")
			}
			_, e = c.VerifyResponse(context.Background(), "msg_1")
			requireCode(t, e, "api.completion_not_found")
			if f.cloud.chats.Load() != 1 {
				t.Fatal("inference repeated")
			}
		})
	}
}
func TestResponsesTamperingAndProviderReceipts(t *testing.T) {
	for _, streaming := range []bool{false, true} {
		for _, provider := range []bool{false, true} {
			c, f := responsesClient(t, streaming, nil)
			f.provider = provider
			f.tamper = !provider
			if _, e := sendResponse(t, c, streaming); e != nil {
				t.Fatal(e)
			}
			_, e := c.VerifyResponse(context.Background(), "resp_fixture")
			code := "signature.payload_mismatch"
			if provider {
				code = "signature.kind_mismatch"
			}
			requireCode(t, e, code)
		}
	}
}
func TestResponsesMissingIDsAndHTTPErrors(t *testing.T) {
	for _, streaming := range []bool{false, true} {
		c, f := responsesClient(t, streaming, nil)
		f.raw = []byte(`{"output":[]}`)
		if streaming {
			f.raw = []byte("data: {\"id\":\"item-only\",\"item\":{\"id\":\"msg_1\"}}\n\n")
		}
		_, e := sendResponse(t, c, streaming)
		requireCode(t, e, "api.invalid_response")
	}
	c, f := responsesClient(t, false, nil)
	f.status = 400
	_, e := sendResponse(t, c, false)
	var status *openai.Error
	if !errors.As(e, &status) || status.StatusCode != f.status {
		t.Fatalf("expected HTTP %d, got %v", f.status, e)
	}
	_, e = c.VerifyResponse(context.Background(), "resp_fixture")
	requireCode(t, e, "api.completion_not_found")
}

func TestResponsesStreamContract(t *testing.T) {
	const start = "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_fixture\",\"status\":\"in_progress\"}}\n\n"
	for _, tc := range []struct {
		name, ending string
		valid        bool
	}{
		{"normal EOF", "", true},
		{"completed without DONE", "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_fixture\",\"status\":\"completed\"}}\n\n", true},
		{"output limit", "event: response.incomplete\ndata: {\"type\":\"response.incomplete\",\"response\":{\"id\":\"resp_fixture\",\"status\":\"incomplete\",\"incomplete_details\":{\"reason\":\"max_output_tokens\"}}}\n\n", true},
		{"failed response", "event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"id\":\"resp_fixture\",\"status\":\"failed\",\"error\":{\"code\":\"server_error\",\"message\":\"failed\"}}}\n\n", true},
		{"DONE with trailing bytes", "data: [DONE]\n\n", true},
		{"conflicting response ID", "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"other\",\"status\":\"completed\"}}\n\n", false},
		{"stream error", "event: error\ndata: {\"type\":\"error\",\"error\":{\"message\":\"failed\"}}\n\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, fixture := responsesClient(t, true, nil)
			events := []byte(start + tc.ending)
			fixture.raw = events
			if tc.valid && tc.ending != "" {
				fixture.raw = append(fixture.raw, []byte("data: tail\n\n\xff")...)
			}
			res, err := openResponseStream(client)
			if err != nil {
				t.Fatal(err)
			}
			var reader io.Reader = res.Body
			if tc.valid && tc.ending != "" {
				reader = io.LimitReader(reader, int64(len(events)))
			}
			body, err := io.ReadAll(reader)
			res.Body.Close()
			if tc.valid {
				if err != nil || !bytes.Equal(body, events) {
					t.Fatalf("wire response changed: %s, %v", body, err)
				}
				receipt, err := client.VerifyResponse(context.Background(), "resp_fixture")
				if err != nil || receipt.ID != "resp_fixture" || receipt.SignatureKind != "gateway" {
					t.Fatalf("receipt: %+v, %v", receipt, err)
				}
			} else {
				requireCode(t, err, "api.invalid_response")
				_, err = client.VerifyResponse(context.Background(), "resp_fixture")
				requireCode(t, err, "api.completion_not_found")
				if fixture.cloud.signatureCalls.Load() != 0 {
					t.Fatal("invalid stream fetched a receipt")
				}
			}
			if fixture.cloud.chats.Load() != 1 {
				t.Fatal("stream replayed inference")
			}
			_, err = client.VerifyResponse(context.Background(), "msg_1")
			requireCode(t, err, "api.completion_not_found")
		})
	}
}
func TestResponsesRejectUnsupportedBeforeIO(t *testing.T) {
	c, f := responsesClient(t, false, func(o *InferenceOptions) { o.E2EE = true })
	_, e := sendResponse(t, c, false)
	requireCode(t, e, "api.invalid_input")
	if f.cloud.attestations.Load() != 0 {
		t.Fatal("E2EE triggered I/O")
	}
	c, f = responsesClient(t, false, nil)
	for _, path := range []string{c.BaseURL() + "responses/resp_fixture", "https://other.test/v1/responses"} {
		req, _ := http.NewRequest("POST", path, strings.NewReader(`{"model":"canonical/model","input":"Hi"}`))
		_, e = c.RoundTrip(req)
		requireCode(t, e, "api.invalid_input")
	}
	direct, e := NewDirectInferenceClient(DirectInferenceOptions{ClientOptions: c.options.ClientOptions})
	if e != nil {
		t.Fatal(e)
	}
	defer direct.Close()
	req, err := http.NewRequest("POST", direct.BaseURL()+"responses", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_, e = direct.RoundTrip(req)
	requireCode(t, e, "api.invalid_input")
	if f.cloud.attestations.Load() != 0 {
		t.Fatal("unsupported endpoint triggered I/O")
	}
}
