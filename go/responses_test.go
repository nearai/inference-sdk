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

	openai "github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/responses"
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
	path := "../test-fixtures/responses/response.json"
	if streaming {
		path = "../test-fixtures/responses/response.sse"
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
func responseParams() ResponsesNewParams {
	return ResponsesNewParams{Model: "canonical/model", Store: openai.Bool(false), Input: responses.ResponseNewParamsInputUnion{OfInputItemList: responses.ResponseInputParam{
		{OfFunctionCall: &responses.ResponseFunctionToolCallParam{CallID: "prior", Name: "weather", Arguments: "{}"}},
		{OfFunctionCallOutput: &responses.ResponseInputItemFunctionCallOutputParam{CallID: openai.String("prior"), Output: responses.ResponseInputItemFunctionCallOutputOutputUnionParam{OfString: openai.String(`{"temperature":20}`)}}},
	}}}
}
func sendResponse(t *testing.T, c *InferenceClient, streaming bool) ([]byte, error) {
	t.Helper()
	if !streaming {
		result, err := c.Responses.New(context.Background(), responseParams())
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
			if tc.streaming {
				events := c.Responses.NewStreaming(t.Context(), responseParams())
				defer events.Close()
				var last, id string
				var sawDelta bool
				for events.Next() {
					event := events.Current()
					last = event.Type
					if last == "response.completed" {
						id = event.Response.ID
					}
					if last == "response.function_call_arguments.delta" {
						sawDelta = true
					}
				}
				if events.Err() != nil || !sawDelta || last != "response.completed" || id != "resp_fixture" {
					t.Fatalf("invalid response stream: %s %s %v", id, last, events.Err())
				}
			} else {
				result, err := c.Responses.New(t.Context(), responseParams())
				if err != nil {
					t.Fatal(err)
				}
				if result.ID != "resp_fixture" || len(result.Output) != 3 || result.Output[2].Type != "function_call" || result.Output[2].Arguments.OfString != `{"city":"UTF-8 City é € 🌍"}` {
					t.Fatal("missing function call")
				}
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
	for _, tc := range streamReceiptCases(t, "responses") {
		t.Run(tc.Name, func(t *testing.T) {
			client, fixture := responsesClient(t, true, nil)
			events := []byte(start + tc.Ending)
			fixture.raw = events
			if tc.Error == "" && tc.Ending != "" {
				fixture.raw = append(fixture.raw, []byte("data: tail\n\n\xff")...)
			}
			res, err := openResponseStream(client)
			if err != nil {
				t.Fatal(err)
			}
			var reader io.Reader = res.Body
			if tc.Error == "" && tc.Ending != "" {
				reader = io.LimitReader(reader, int64(len(events)))
			}
			body, err := io.ReadAll(reader)
			res.Body.Close()
			if tc.Error == "" {
				if err != nil || !bytes.Equal(body, events) {
					t.Fatalf("wire response changed: %s, %v", body, err)
				}
				receipt, err := client.VerifyResponse(context.Background(), "resp_fixture")
				if err != nil || receipt.ID != "resp_fixture" || receipt.SignatureKind != "gateway" {
					t.Fatalf("receipt: %+v, %v", receipt, err)
				}
			} else {
				requireCode(t, err, tc.Error)
				_, err = client.VerifyResponse(context.Background(), "resp_fixture")
				requireCode(t, err, tc.Error)

			}
			if fixture.cloud.chats.Load() != 1 {
				t.Fatal("stream replayed inference")
			}
			for _, id := range []string{"msg_1", "event_only", "other"} {
				_, err = client.VerifyResponse(context.Background(), id)
				requireCode(t, err, "api.completion_not_found")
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
