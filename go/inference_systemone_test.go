package nearai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type systemOneResponseFixture struct {
	Valid   []json.RawMessage
	Invalid map[string]json.RawMessage
}

func systemOneVectors(t *testing.T) systemOneResponseFixture {
	t.Helper()
	data, err := os.ReadFile("../test-fixtures/systemone-responses.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture systemOneResponseFixture
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	return fixture
}
func TestSystemOneParamsJSONRoundTrip(t *testing.T) {
	const wire = `{"model":"m","state":{"n":9007199254740993},"questions":{"n":{"type":"noul","instructions":"Urgent?","criteria":{"true":"Urgent"}},"c":{"type":"choice","instructions":"Team?","criteria":{"billing":null}},"s":{"type":"score","instructions":"Priority?","criteria":["Low","High"]},"b":{"type":"box","instructions":"Locate the logo"}}}`
	var request SystemOneParams
	if err := json.Unmarshal([]byte(wire), &request); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	want, err := decodeObject([]byte(wire))
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeObject(body)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("question round trip: %s, %v", body, err)
	}
}

func TestSystemOneResponseVectors(t *testing.T) {
	fixture := systemOneVectors(t)
	for _, body := range fixture.Valid {
		var want struct {
			Model   string
			Answers map[string]struct {
				Type string
				Noul float64
				Box  struct{ Top float64 }
			}
			Usage SystemOneDecisionUsage
		}
		if err := json.Unmarshal(body, &want); err != nil {
			t.Fatal(err)
		}
		data, err := decodeSystemOneResponse(body)
		if err != nil {
			t.Fatal(err)
		}
		if data.Model != want.Model || !reflect.DeepEqual(data.Usage, want.Usage) {
			t.Fatalf("unexpected model or token counts: %s, %+v", data.Model, data.Usage)
		}
		if len(data.Answers) != len(want.Answers) {
			t.Fatalf("got %d answers, want %d", len(data.Answers), len(want.Answers))
		}
		for name, expected := range want.Answers {
			if answer, ok := data.Answers[name]; !ok || answer.answerType() != expected.Type {
				t.Fatalf("expected %q to be a %s answer", name, expected.Type)
			}
		}
		if answer, ok := data.Answers["__proto__"].(SystemOneNoulAnswer); !ok || answer.Noul != want.Answers["__proto__"].Noul {
			t.Fatal("incorrect named noul answer")
		}
		if answer, ok := data.Answers["region"].(SystemOneBoxAnswer); !ok || answer.Box.Top != want.Answers["region"].Box.Top {
			t.Fatal("incorrect named box answer")
		}
	}
	for name, body := range fixture.Invalid {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeSystemOneResponse(body); err == nil {
				t.Fatalf("accepted %s", body)
			}
		})
	}
	if _, err := decodeSystemOneResponse([]byte{'{', 0xff, '}'}); err == nil {
		t.Fatal("accepted invalid UTF-8")
	}
}

type systemOneCloud struct {
	f                   *fakeCloud
	body, id            string
	status              int
	tamper, wrongSigner bool
	calls               atomic.Int32
	dropDecisionAt      int32
	truncateBody        bool
	expectedRequest     []byte
}

func (f *systemOneCloud) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/v1/signature/") {
		f.f.signatureCalls.Add(1)
		f.f.mu.Lock()
		sig := f.f.signatures[strings.TrimPrefix(r.URL.Path, "/v1/signature/")]
		f.f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"signature_kind": sig.Kind, "text": sig.SignedText, "signature": sig.Signature, "signing_algo": sig.Signer.SigningAlgo, "signing_address": sig.Signer.SigningAddress})
		return
	}
	if r.URL.Path != "/v1/systemone" {
		f.f.ServeHTTP(w, r)
		return
	}
	if f.calls.Add(1) == f.dropDecisionAt {
		// Consume the request, then lose the response on a reused connection.
		_, _ = io.Copy(io.Discard, r.Body)
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			f.f.t.Error(err)
			return
		}
		_ = conn.Close()
		return
	}
	if r.Header.Get("Authorization") != "Bearer test" || r.Header.Get("Api-Key") != "" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Accept-Encoding") != "identity" || r.Header.Get(NoAliasingHeader) != "true" {
		f.f.t.Errorf("incorrect owned headers: %v", r.Header)
	}
	wantKey := ""
	if f.f.tee {
		wantKey = f.f.a.SigningPublicKey
		if f.f.a.Signer.SigningAlgo == ECDSA {
			wantKey = strings.TrimPrefix(wantKey, "04")
		}
		if f.f.extraModel {
			wantKey = strings.Repeat("22", 32)
		}
	}
	if r.Header.Get("X-Model-Pub-Key") != wantKey {
		f.f.t.Errorf("model routing key = %q, want %q", r.Header.Get("X-Model-Pub-Key"), wantKey)
	}
	for _, name := range []string{"X-Client-Pub-Key", "X-Signing-Algo", "Digest", "Content-Encoding"} {
		if r.Header.Get(name) != "" {
			f.f.t.Errorf("unexpected %s", name)
		}
	}
	if f.status != 0 {
		if f.f.encoding != "" {
			w.Header().Set("Content-Encoding", f.f.encoding)
		}
		w.WriteHeader(f.status)
		return
	}
	body, _ := io.ReadAll(r.Body)
	if f.expectedRequest != nil && !bytes.Equal(body, f.expectedRequest) {
		f.f.t.Errorf("System One changed the JSON image request: %s", body)
	}
	sig := f.f.completionSignature(body, []byte(f.body), f.f.tee)
	if f.wrongSigner {
		sig.Signer.SigningAddress = strings.Repeat("11", len(sig.Signer.SigningAddress)/2)
	}
	f.f.mu.Lock()
	f.f.signatures[f.id] = sig
	f.f.mu.Unlock()
	w.Header().Set("X-Generation-Id", f.id)
	if f.truncateBody {
		w.Header().Set("Content-Length", strconv.Itoa(len(f.body)+1))
	}
	wire := f.body
	if f.tamper {
		wire += " "
	}
	writeEncodedResponse(f.f.t, w, []byte(wire), f.f.encoding)
}
func systemOneClient(t *testing.T, tee bool, algo SigningAlgo, modify func(*systemOneCloud, *InferenceOptions)) (*InferenceClient, *systemOneCloud) {
	t.Helper()
	f := &systemOneCloud{f: newFakeCloud(t), id: "decision/with % space", body: " \n" + string(systemOneVectors(t).Valid[0]) + " \n"}
	f.f.tee = tee
	if algo == ECDSA {
		f.f.useECDSA()
		// Exercise normalization of an uncompressed public key with its 04 prefix.
		f.f.a.SigningPublicKey = "04" + f.f.a.SigningPublicKey
	}
	c, _ := fakeClient(t, f, func(o *InferenceOptions) {
		o.SigningAlgo = algo
		if modify != nil {
			modify(f, o)
		}
	})
	return c, f
}
func systemOneRequest() SystemOneParams {
	return SystemOneParams{Model: "canonical/model", State: map[string]string{"text": "hello"}, Questions: SystemOneQuestions{"__proto__": SystemOneNoulQuestion{Instructions: "Is this a greeting?"}}}
}

func TestSystemOneClearResponseCache(t *testing.T) {
	c, _ := systemOneClient(t, true, Ed25519, nil)
	for i := 0; i < 2; i++ {
		result, err := c.SystemOne(context.Background(), systemOneRequest())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.VerifyResponse(context.Background(), result.DecisionID); err != nil {
			t.Fatal(err)
		}
		c.ClearResponseCache()
		_, err = c.VerifyResponse(context.Background(), result.DecisionID)
		requireCode(t, err, "api.completion_not_found")
	}
}

func TestSystemOnePlaintextKeyRoutingAndReceipt(t *testing.T) {
	for _, tee := range []bool{false, true} {
		for _, algo := range []SigningAlgo{Ed25519, ECDSA} {
			t.Run(fmt.Sprintf("tee=%t/%s", tee, algo), func(t *testing.T) {
				c, f := systemOneClient(t, tee, algo, nil)
				headers := http.Header{"Authorization": {"Bearer bad"}, "Api-Key": {"bad"}, "Accept-Encoding": {"gzip"}, "Content-Encoding": {"gzip"}, "X-Model-Pub-Key": {"bad"}, "Digest": {"bad"}}
				result, err := c.SystemOneWithHeaders(context.Background(), systemOneRequest(), headers)
				if err != nil {
					t.Fatal(err)
				}
				if result.DecisionID != f.id {
					t.Fatal("receipt ID must come from header")
				}
				if result.Model == "" || len(result.Answers) == 0 {
					t.Fatal("expected model and answers")
				}
				if result.Usage.InputTokens != nil || result.Usage.OutputTokens == nil || *result.Usage.OutputTokens != 0 {
					t.Fatalf("expected null input tokens and zero output tokens, got %+v", result.Usage)
				}
				receipt, err := c.VerifyResponse(context.Background(), result.DecisionID)
				if err != nil {
					t.Fatal(err)
				}
				if receipt.ID != result.DecisionID {
					t.Fatal("unexpected receipt ID")
				}
				if receipt.SignatureKind != map[bool]string{true: "provider_tee", false: "gateway"}[tee] {
					t.Fatal("wrong attribution")
				}
				if _, err = c.VerifyResponse(context.Background(), result.DecisionID); err != nil || f.f.signatureCalls.Load() != 1 {
					t.Fatal("receipt verification not memoized", err)
				}
			})
		}
	}
}
func TestSystemOnePreservesJSONImagesAndBoxReceipts(t *testing.T) {
	image := map[string]any{"type": "image_url", "image_url": map[string]string{"url": "data:image/png;base64,ZmFrZS1pbWFnZQ=="}}
	request := SystemOneParams{
		Model: "canonical/model", State: map[string]any{"canvas": image},
		Questions: SystemOneQuestions{
			"region":    SystemOneBoxQuestion{Instructions: []any{"Locate the rectangle", image}},
			"__proto__": SystemOneNoulQuestion{Instructions: "Does the canvas match?", Criteria: &SystemOneNoulCriteria{Yes: image}},
		},
	}
	for _, assets := range []bool{false, true} {
		if assets {
			request.Assets = map[string]SystemOneImageAsset{"<photo>": {Format: SystemOnePNG, DataBase64: "ZmFrZS1pbWFnZQ=="}}
			request.State = map[string]any{"canvas": []any{"<photo>", image}}
			request.Questions["region"] = SystemOneBoxQuestion{Instructions: "Locate <photo> now"}
			request.Questions["__proto__"] = SystemOneNoulQuestion{Instructions: "Does it match?", Criteria: &SystemOneNoulCriteria{Yes: "<photo>"}}
		}
		expected, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		for _, algo := range []SigningAlgo{Ed25519, ECDSA} {
			t.Run(string(algo), func(t *testing.T) {
				c, f := systemOneClient(t, false, algo, func(f *systemOneCloud, _ *InferenceOptions) {
					f.expectedRequest = expected
				})
				result, err := c.SystemOne(context.Background(), request)
				if err != nil {
					t.Fatal(err)
				}
				answer := result.Answers["region"].(SystemOneBoxAnswer)
				if answer.Box.Top != 0.31 || answer.Confidence == nil || *answer.Confidence != 0.82 {
					t.Fatalf("wrong box answer: %+v", answer)
				}
				answer.Box.Top = 0
				receipt, err := c.VerifyResponse(context.Background(), result.DecisionID)
				if err != nil {
					t.Fatal(err)
				}
				if receipt.SignatureKind != "gateway" || f.calls.Load() != 1 || f.f.signatureCalls.Load() != 1 {
					t.Fatal("expected one request and its Gateway receipt")
				}
			})
		}
	}
}

func TestSystemOneRejectsAnotherVerifiedSigner(t *testing.T) {
	c, _ := systemOneClient(t, true, Ed25519, func(f *systemOneCloud, _ *InferenceOptions) {
		f.f.extraModel = true
	})
	result, err := c.SystemOne(context.Background(), systemOneRequest())
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.VerifyResponse(context.Background(), result.DecisionID)
	requireCode(t, err, "signature.signer_mismatch")
}

func TestSystemOneCompressedResponses(t *testing.T) {
	for _, encoding := range []string{"gzip", "br"} {
		for _, mode := range []string{"receipt", "tamper", "padded"} {
			t.Run(encoding+"/"+mode, func(t *testing.T) {
				c, f := systemOneClient(t, true, Ed25519, func(f *systemOneCloud, o *InferenceOptions) {
					f.f.encoding = encoding
					f.tamper = mode == "tamper"
					if mode == "padded" {
						f.body += strings.Repeat(" ", 4096)
					}
				})
				result, err := c.SystemOne(context.Background(), systemOneRequest())
				if err != nil {
					t.Fatal(err)
				}
				_, err = c.VerifyResponse(context.Background(), result.DecisionID)
				if mode == "tamper" {
					requireCode(t, err, "signature.payload_mismatch")
				} else if err != nil {
					t.Fatal(err)
				}
				if f.calls.Load() != 1 {
					t.Fatal("compressed response repeated inference")
				}
			})
		}
	}
}

func TestSystemOneSharesChatSession(t *testing.T) {
	for _, decisionFirst := range []bool{false, true} {
		t.Run(fmt.Sprint(decisionFirst), func(t *testing.T) {
			c, f := systemOneClient(t, true, Ed25519, nil)
			ctx := context.Background()
			chat := func() error {
				_, err := c.Chat.Completions.New(ctx, typedChatRequest())
				return err
			}
			decision := func() error {
				_, err := c.SystemOne(ctx, systemOneRequest())
				return err
			}
			calls := []func() error{chat, decision}
			if decisionFirst {
				calls[0], calls[1] = calls[1], calls[0]
			}
			for _, call := range calls {
				if err := call(); err != nil {
					t.Fatal(err)
				}
			}
			if f.f.attestations.Load() != 2 {
				t.Fatalf("expected one Gateway and one model report, got %d", f.f.attestations.Load())
			}
		})
	}
}

func TestSystemOneRechecksGoldenBeforeRetry(t *testing.T) {
	client, cloud := systemOneClient(t, true, Ed25519, func(f *systemOneCloud, o *InferenceOptions) {
		f.status = http.StatusServiceUnavailable
		o.MaxRetries = 1
		o.GoldenMeasurements = GoldenMeasurementsVerifierFunc(func(context.Context, VerifiedAttestation, []VerifiedAttestation) (*GoldenMeasurementsResult, error) {
			if f.calls.Load() > 0 {
				return nil, goldenError("revoked")
			}
			return &GoldenMeasurementsResult{Digest: "custom"}, nil
		})
	})
	_, err := client.SystemOne(t.Context(), systemOneRequest())
	requireGoldenReason(t, err, "revoked")
	if got := cloud.calls.Load(); got != 1 {
		t.Fatalf("sent %d requests, want 1", got)
	}
}

func TestSystemOneRejectsUnsupportedRequests(t *testing.T) {
	for _, tc := range []struct {
		name      string
		configure func(*InferenceOptions)
		change    func(*SystemOneParams)
	}{
		{name: "e2ee", configure: func(o *InferenceOptions) { o.E2EE = true }},
		{name: "ohttp", configure: func(o *InferenceOptions) { o.OHTTP = true }},
		{name: "no state", change: func(r *SystemOneParams) { r.State = nil }},
		{name: "no questions", change: func(r *SystemOneParams) { r.Questions = nil }},
		{name: "missing instructions", change: func(r *SystemOneParams) {
			r.Questions = SystemOneQuestions{"q": SystemOneChoiceQuestion{Criteria: map[string]SystemOneContent{"keep": nil}}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, cloud := systemOneClient(t, true, Ed25519, func(_ *systemOneCloud, o *InferenceOptions) {
				if tc.configure != nil {
					tc.configure(o)
				}
			})
			request := systemOneRequest()
			if tc.change != nil {
				tc.change(&request)
			}
			_, err := client.SystemOne(t.Context(), request)
			requireCode(t, err, "api.invalid_input")
			if cloud.f.attestations.Load() != 0 || cloud.calls.Load() != 0 || cloud.f.signatureCalls.Load() != 0 {
				t.Fatal("invalid input triggered a network request")
			}
		})
	}
}

func TestSystemOnePreflightFailures(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		configure  func(*fakeCloud)
	}{
		{"bad model", "binding.model_public_key_mismatch", func(f *fakeCloud) { f.badModel = true }},
		{"missing key", "e2ee.model_public_key_required", func(f *fakeCloud) { f.missingModelKey = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, cloud := systemOneClient(t, true, Ed25519, func(f *systemOneCloud, o *InferenceOptions) {
				o.MaxRetries = 2
				tc.configure(f.f)
			})
			_, err := client.SystemOne(t.Context(), systemOneRequest())
			requireCode(t, err, tc.code)
			if cloud.f.modelReports.Load() != 1 || cloud.calls.Load() != 0 || cloud.f.signatureCalls.Load() != 0 {
				t.Fatal("preflight rejection triggered a retry, decision or signature request")
			}
		})
	}
}

func TestSystemOneResponseFailures(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		configure  func(*systemOneCloud)
	}{
		{"rate limited", "api.http_status", func(f *systemOneCloud) { f.status = 429 }},
		{"unavailable with invalid gzip", "api.http_status", func(f *systemOneCloud) {
			f.status = 503
			f.f.encoding = "gzip"
		}},
		{"truncated", "api.transport_failed", func(f *systemOneCloud) { f.truncateBody = true }},
		{"missing ID", "api.invalid_response", func(f *systemOneCloud) { f.id = "" }},
		{"missing ID and truncated", "api.invalid_response", func(f *systemOneCloud) {
			f.id = ""
			f.truncateBody = true
		}},
		{"incomplete", "api.invalid_response", func(f *systemOneCloud) { f.body = "{}" }},
		{"non JSON", "api.invalid_response", func(f *systemOneCloud) { f.body = "not JSON" }},
		{"probability", "api.invalid_response", func(f *systemOneCloud) {
			f.body = string(systemOneVectors(f.f.t).Invalid["noul above one"])
		}},
		{"missing answer", "api.invalid_response", func(f *systemOneCloud) {
			f.body = `{"model":"canonical/model","answers":{},"usage":{"input_tokens":1,"output_tokens":1}}`
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, cloud := systemOneClient(t, true, Ed25519, func(f *systemOneCloud, o *InferenceOptions) {
				tc.configure(f)
				if f.status == 0 {
					o.MaxRetries = 2
				}
			})
			_, err := client.SystemOne(t.Context(), systemOneRequest())
			failure := requireCode(t, err, tc.code)
			if failure.Retryable {
				t.Fatal("inference failure must not suggest replay")
			}
			if cloud.status != 0 && failure.Details["status"] != cloud.status {
				t.Fatalf("expected status %d, got %v", cloud.status, failure.Details)
			}
			if tc.code == "api.transport_failed" && failure.Details["reason"] != "response_body" {
				t.Fatalf("wrong body error: %#v", failure)
			}
			_, err = client.VerifyResponse(t.Context(), cloud.id)
			requireCode(t, err, "api.completion_not_found")
			if cloud.calls.Load() != 1 || cloud.f.signatureCalls.Load() != 0 {
				t.Fatal("invalid response triggered a replay or signature request")
			}
		})
	}
}

func TestSystemOneReceiptFailures(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		configure  func(*systemOneCloud)
	}{
		{"tampered payload", "signature.payload_mismatch", func(f *systemOneCloud) { f.tamper = true }},
		{"altered signer address", "signature.invalid", func(f *systemOneCloud) { f.wrongSigner = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, cloud := systemOneClient(t, true, Ed25519, func(f *systemOneCloud, o *InferenceOptions) {
				o.MaxRetries = 2
				tc.configure(f)
			})
			result, err := client.SystemOne(t.Context(), systemOneRequest())
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.VerifyResponse(t.Context(), result.DecisionID)
			requireCode(t, err, tc.code)
			if cloud.calls.Load() != 1 || cloud.f.signatureCalls.Load() != 1 {
				t.Fatal("expected one decision and one signature request")
			}
		})
	}
}

func TestSystemOneCancellationAndClose(t *testing.T) {
	c, _ := systemOneClient(t, false, Ed25519, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.SystemOne(ctx, systemOneRequest())
	if err != context.Canceled {
		t.Fatal(err)
	}
	_ = c.Close()
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err = c.SystemOne(ctx, systemOneRequest())
	requireCode(t, err, "api.client_closed")
}

func TestSystemOneDoesNotReplayAfterConnectionFailure(t *testing.T) {
	for _, tc := range []struct {
		header, source string
		value          []string
	}{
		{"", "none", nil},
		{"Idempotency-Key", "client", []string{"decision-key"}},
		{"Idempotency-Key", "call", []string{"decision-key"}},
		{"X-Idempotency-Key", "client", []string{"decision-key"}},
		{"X-Idempotency-Key", "call", []string{"decision-key"}},
		{"Idempotency-Key", "client-empty", []string{}},
		{"Idempotency-Key", "call-empty", []string{}},
	} {
		t.Run(tc.header+"/"+tc.source, func(t *testing.T) {
			transport := &http.Transport{}
			t.Cleanup(transport.CloseIdleConnections)
			c, f := systemOneClient(t, false, Ed25519, func(f *systemOneCloud, o *InferenceOptions) {
				f.dropDecisionAt = 2
				o.HTTPClient = &http.Client{Transport: transport}
				if strings.HasPrefix(tc.source, "client") {
					o.Headers = http.Header{tc.header: tc.value}
				}
			})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := c.SystemOne(ctx, systemOneRequest()); err != nil {
				t.Fatal(err)
			}
			var reused atomic.Bool
			ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
				GotConn: func(info httptrace.GotConnInfo) {
					if info.Reused {
						reused.Store(true)
					}
				},
			})
			var headers http.Header
			if strings.HasPrefix(tc.source, "call") {
				headers = http.Header{tc.header: tc.value}
			}
			_, err := c.SystemOneWithHeaders(ctx, systemOneRequest(), headers)
			if !reused.Load() {
				t.Fatal("did not exercise a reused connection")
			}
			if f.calls.Load() != 2 {
				t.Fatalf("decision was replayed: %d requests, want warmup + one failed request", f.calls.Load())
			}
			requireCode(t, err, "api.transport_failed")
			if err.(*Error).Retryable || err.(*Error).Details["reason"] != "request" {
				t.Fatalf("wrong inference transport error: %#v", err)
			}
		})
	}
}

func TestSystemOnePreservesStructuredLegendNumbers(t *testing.T) {
	for _, number := range []string{"9007199254740993", "-9007199254740993", "0.12345678901234567890123456789", "1e400", "-0"} {
		t.Run(number, func(t *testing.T) {
			wire := fmt.Sprintf(`{"id":"body-id","future":true,"model":"canonical/model","answers":{"q":{"type":"score","score":1.5,"confidence":0.9,"probabilities":{"1":1},"legend":{"1":{"value":%s},"2":[%s,{"value":%s}],"3":"text"}}},"usage":{"input_tokens":1,"output_tokens":1}}`, number, number, number)
			c, _ := systemOneClient(t, false, Ed25519, func(f *systemOneCloud, _ *InferenceOptions) { f.body = wire })
			request := systemOneRequest()
			request.Questions = SystemOneQuestions{"q": SystemOneScoreQuestion{Instructions: "Rate this", Criteria: []SystemOneContent{"low", "high"}}}
			result, err := c.SystemOne(context.Background(), request)
			if err != nil {
				t.Fatal(err)
			}
			answer := result.Answers["q"].(SystemOneScoreAnswer)
			nested := answer.Legend["1"].(map[string]any)["value"]
			array := answer.Legend["2"].([]any)
			for _, value := range []any{nested, array[0], array[1].(map[string]any)["value"]} {
				n, ok := value.(json.Number)
				if !ok || n.String() != number {
					t.Fatalf("number changed: %#v (%T), want json.Number(%s)", value, value, number)
				}
			}
			if answer.Score != 1.5 || answer.Probabilities["1"] != 1 {
				t.Fatal("typed numeric answer fields changed")
			}
			encoded, err := json.Marshal(answer.Legend)
			if err != nil || !bytes.Contains(encoded, []byte(`"value":`+number)) {
				t.Fatalf("roundtrip lost number: %s, %v", encoded, err)
			}
			if _, err := c.VerifyResponse(context.Background(), result.DecisionID); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSystemOneAnswerTypeMismatchDoesNotCreateReceipt(t *testing.T) {
	client, cloud := systemOneClient(t, true, Ed25519, nil)
	o, verify := standaloneTestOptions(t, client)
	request := systemOneRequest()
	// The response fixture contains a Noul answer under this name.
	request.Questions["__proto__"] = SystemOneBoxQuestion{Instructions: "Locate the object"}
	_, err := SystemOne(t.Context(), request, o)
	requireCode(t, err, "api.invalid_response")
	_, err = VerifyResponse(t.Context(), o.Receipt, verify)
	requireCode(t, err, "api.completion_not_found")
	if cloud.calls.Load() != 1 || cloud.f.signatureCalls.Load() != 0 {
		t.Fatal("invalid decision was replayed or registered")
	}
}
