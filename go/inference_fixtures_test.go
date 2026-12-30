package nearai

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/andybalholm/brotli"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	secpecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	openai "github.com/openai/openai-go/v3"
)

type fakeCloud struct {
	authorization    string
	expectedHost     string
	encrypt          bool
	streamBody       string
	encoding         string
	t                *testing.T
	a                Attestation
	q                QuoteVerificationResult
	ohttp            *OHTTPAttestation
	priv             ed25519.PrivateKey
	ecdsaKey         *secp.PrivateKey
	mu               sync.Mutex
	signatureStatus  atomic.Int32
	signatureCalls   atomic.Int32
	unavailable      atomic.Bool
	signatureWait    <-chan struct{}
	signatures       map[string]CompletionSignature
	next             int
	metadata         atomic.Int32
	attestations     atomic.Int32
	modelReports     atomic.Int32
	firstModelStatus int
	modelReplicas    []string
	chats            atomic.Int32
	dropChatAt       int32
	extraModel       bool
	sharedModel      bool
	emptyModels      bool
	gatewayReceipt   bool
	badSharedModel   bool
	missingModelKey  bool
	onlyLastModelKey bool
	tee              bool
	modelMetadata    *ModelMetadata
	stream           bool
	tamper           bool
	badModel         bool
	malformedModel   bool
	slow             <-chan struct{}
}

func newFakeCloud(t *testing.T) *fakeCloud {
	a, q, key := attestationFixture(t, Ed25519)
	return &fakeCloud{t: t, a: a, q: q, priv: key, signatures: map[string]CompletionSignature{}, authorization: "Bearer test"}
}

func (f *fakeCloud) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	f.ServeHTTP(w, r)
	return w.Result(), nil
}

func (f *fakeCloud) useECDSA() {
	key, err := secp.GeneratePrivateKey()
	if err != nil {
		f.t.Fatal(err)
	}
	f.ecdsaKey = key
	public := key.PubKey().SerializeUncompressed()[1:]
	address := keccak(public)[12:]
	f.a.Signer = SigningIdentity{ECDSA, hex.EncodeToString(address)}
	f.a.SigningPublicKey = hex.EncodeToString(public)
	clear(f.q.ReportData[:32])
	copy(f.q.ReportData, address)
}

func (f *fakeCloud) sign(text string) string {
	if f.ecdsaKey == nil {
		return hex.EncodeToString(ed25519.Sign(f.priv, []byte(text)))
	}
	digest := keccak([]byte(fmt.Sprintf("\x19Ethereum Signed Message:\n%d%s", len(text), text)))
	compact := secpecdsa.SignCompact(f.ecdsaKey, digest, false)
	return hex.EncodeToString(append(compact[1:], compact[0]))
}
func (f *fakeCloud) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/v1/chat/completions" && r.Header.Get("Accept-Encoding") != "identity" {
		f.t.Errorf("Chat did not force identity encoding")
	}
	if f.expectedHost != "" && r.Host != f.expectedHost {
		f.t.Errorf("unexpected authority %q", r.Host)
	}
	if strings.HasSuffix(r.URL.Path, "/attestation/report") && !r.URL.Query().Has("model") {
		for _, name := range []string{"Authorization", "Api-Key", "X-Api-Key"} {
			if r.Header.Get(name) != "" {
				f.t.Errorf("attestation sent %s", name)
			}
		}
	} else if r.Header.Get("Authorization") != f.authorization {
		http.Error(w, "bad auth", 401)
		return
	}
	switch {
	case strings.Contains(r.URL.Path, "/model/"):
		f.metadata.Add(1)
		if path := r.URL.EscapedPath(); path != "/v1/model/canonical%2Fmodel" && path != "/v1/model/other%2Fmodel" {
			f.t.Errorf("model URL %s", r.URL.EscapedPath())
		}
		provider, supported := "proxy", f.tee
		if f.modelMetadata != nil {
			provider, supported = f.modelMetadata.ProviderType, f.modelMetadata.AttestationSupported
		} else if f.tee {
			provider = "vllm"
		}
		json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]any{"providerType": provider, "attestationSupported": supported}})
	case strings.HasSuffix(r.URL.Path, "/attestation/report"):
		f.attestations.Add(1)
		if f.slow != nil {
			<-f.slow
		}
		n := r.URL.Query().Get("nonce")
		nb, _ := unhex(n)
		report := append([]byte(nil), f.q.ReportData...)
		copy(report[32:], nb)
		model := r.URL.Query().Get("model")
		keyMode := r.URL.Query().Get("key_mode")
		if keyMode == "ephemeral" {
			key, _ := hex.DecodeString(f.a.SigningPublicKey)
			binding := ephemeralModelBinding(key, model, f.a.Signer.SigningAlgo)
			copy(report[:32], binding[:])
		}
		q := f.q
		q.ReportData = report
		quote, _ := json.Marshal(q)
		a := map[string]any{
			"request_nonce":      n,
			"signing_algo":       f.a.Signer.SigningAlgo,
			"signing_address":    f.a.Signer.SigningAddress,
			"signing_public_key": f.a.SigningPublicKey,
			"intel_quote":        string(quote),
			"event_log":          f.a.EventLog,
			"report_data":        hex.EncodeToString(report),
			"info":               map[string]any{"tcb_info": map[string]any{"app_compose": f.a.AppCompose}},
		}
		if f.a.VMConfig != "" {
			a["info"].(map[string]any)["vm_config"] = f.a.VMConfig
		}
		if keyMode == "ephemeral" {
			a["key_mode"] = keyMode
			a["model_name"] = model
		}
		if f.a.ComposeManagerAttestation != nil && model != "" {
			manager := *f.a.ComposeManagerAttestation
			manager.Nonce = n
			managerQuote := q
			managerQuote.ReportData = bytes.Clone(report)
			actionsHash, _ := hex.DecodeString(manager.ActionsHash)
			copy(managerQuote.ReportData, actionsHash)
			managerQuoteBytes, _ := json.Marshal(managerQuote)
			manager.IntelQuote = string(managerQuoteBytes)
			a["compose_manager_attestation"] = manager
		}
		if model != "" {
			generation := f.modelReports.Add(1)
			if generation == 1 && f.firstModelStatus != 0 {
				w.WriteHeader(f.firstModelStatus)
				return
			}
			if f.missingModelKey {
				delete(a, "signing_public_key")
			}
			items := []any{a}
			if f.sharedModel {
				a["info"].(map[string]any)["instance_id"] = "instance-0"
				other := maps.Clone(a)
				const compose = `{"docker_compose_file":"services: {}","name":"second-instance"}`
				other["info"] = map[string]any{"instance_id": "instance-1", "tcb_info": map[string]any{"app_compose": compose}}
				otherQuote := q
				otherQuote.MRConfigID = bytes.Clone(q.MRConfigID)
				hash := sha256.Sum256([]byte(compose))
				copy(otherQuote.MRConfigID[1:], hash[:])
				otherQuote.DebugEnabled = f.badSharedModel
				otherQuote.AdvisoryIDs = append(slices.Clone(q.AdvisoryIDs), fmt.Sprintf("generation-%d", generation))
				encoded, _ := json.Marshal(otherQuote)
				other["intel_quote"] = string(encoded)
				items = append(items, other)
			}
			if f.extraModel || f.modelReplicas != nil {
				other := maps.Clone(a)
				other["signing_address"] = strings.Repeat("22", 32)
				other["signing_public_key"] = other["signing_address"]
				if f.a.Signer.SigningAlgo == ECDSA {
					key := secp.PrivKeyFromBytes(bytes.Repeat([]byte{0x22}, 32))
					public := key.PubKey().SerializeUncompressed()[1:]
					other["signing_public_key"] = hex.EncodeToString(public)
					other["signing_address"] = hex.EncodeToString(keccak(public)[12:])
				}
				report := append([]byte(nil), q.ReportData...)
				clear(report[:32])
				address, _ := hex.DecodeString(other["signing_address"].(string))
				copy(report, address)
				if keyMode == "ephemeral" {
					key, _ := hex.DecodeString(other["signing_public_key"].(string))
					digest := ephemeralModelBinding(key, model, f.a.Signer.SigningAlgo)
					copy(report[:32], digest[:])
				}
				otherQuote := q
				otherQuote.ReportData = report
				other["report_data"] = hex.EncodeToString(report)
				index := 0
				if f.sharedModel || f.modelReplicas != nil {
					index = 1
				}
				if f.modelReplicas != nil {
					a["intel_quote"] = replicaQuote(q, f.modelReplicas[0])
					other["intel_quote"] = replicaQuote(otherQuote, f.modelReplicas[1])
				} else {
					encoded, _ := json.Marshal(otherQuote)
					other["intel_quote"] = string(encoded)
				}
				items = slices.Insert(items, index, any(other))
			}

			if f.badModel {
				bad := map[string]any{}
				for k, v := range a {
					bad[k] = v
				}
				bad["signing_address"] = strings.Repeat("22", 32)
				items = append(items, bad)
			}
			if f.malformedModel {
				malformed := map[string]any{}
				for k, v := range a {
					if k != "intel_quote" {
						malformed[k] = v
					}
				}
				items = append([]any{malformed}, append(items, malformed)...)
			}
			if f.emptyModels {
				items = []any{}
			}
			if f.onlyLastModelKey {
				for _, item := range items[:len(items)-1] {
					delete(item.(map[string]any), "signing_public_key")
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"model_attestations": items})
		} else {
			root := map[string]any{"gateway_attestation": a}
			if f.ohttp != nil {
				root["ohttp_attestation"] = f.ohttp
			}
			json.NewEncoder(w).Encode(root)
		}
	case strings.HasSuffix(r.URL.Path, "/chat/completions"):
		if f.chats.Add(1) == f.dropChatAt {
			_, _ = io.Copy(io.Discard, r.Body)
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				f.t.Error(err)
				return
			}
			_ = conn.Close()
			return
		}
		if f.encrypt {
			if r.Header.Get("X-Signing-Algo") != string(f.a.Signer.SigningAlgo) || r.Header.Get("X-Model-Pub-Key") != f.a.SigningPublicKey {
				f.t.Error("missing E2EE signing algorithm")
			}
		} else if r.Header.Get("X-Signing-Algo") != "" || r.Header.Get("X-Client-Pub-Key") != "" {
			f.t.Error("E2EE headers on plaintext request")
		}
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get(NoAliasingHeader) != "true" {
			f.t.Error("missing no-aliasing")
		}
		f.mu.Lock()
		f.next++
		id := "chat-" + strconv.Itoa(f.next)
		f.mu.Unlock()
		reply := `{"id":"` + id + `","choices":[{"message":{"content":"answer"}}]}`
		if f.stream {
			reply = "data: {\"id\":\"" + id + "\",\"choices\":[{\"delta\":{\"content\":\"answer\"}}]}\r\n\r\ndata: [DONE]\r\n\r\n"
			w.Header().Set("Content-Type", "text/event-stream")
		} else {
			w.Header().Set("Content-Type", "application/json")
		}
		if f.encrypt {
			var input map[string]any
			json.Unmarshal(body, &input)
			content, _ := objects(input["messages"])[0]["content"].(string)
			seed := f.priv.Seed()
			h := sha512.Sum512(seed)
			secret := h[:32]
			secret[0] &= 248
			secret[31] &= 127
			secret[31] |= 64
			if f.ecdsaKey != nil {
				secret = f.ecdsaKey.Serialize()
			}
			aad, err := requestAAD(f.a.Signer.SigningAlgo, r.Header.Get("X-Client-Pub-Key"))
			if err != nil {
				f.t.Fatal(err)
			}
			message, err := decryptTextWithAAD(content, e2eeKey{algo: f.a.Signer.SigningAlgo, secret: secret}, fieldAAD(aad, "messages[].content"))
			if err != nil || message != "review" {
				f.t.Errorf("E2EE request: %q %v", message, err)
			}
			encrypted, err := encryptText("answer", E2EEModelKey{f.a.Signer.SigningAlgo, r.Header.Get("X-Client-Pub-Key")})
			if err != nil {
				f.t.Error(err)
			}
			reply = strings.ReplaceAll(reply, "answer", encrypted)
		}
		if f.streamBody != "" {
			reply = f.streamBody
		}
		sig := f.completionSignature(body, []byte(reply), f.tee && !f.gatewayReceipt)
		f.mu.Lock()
		f.signatures[id] = sig
		f.mu.Unlock()
		if f.tamper {
			reply = strings.ReplaceAll(reply, "answer", "altered")
		}
		writeEncodedResponse(f.t, w, []byte(reply), f.encoding)
	case strings.Contains(r.URL.Path, "/signature/"):
		f.signatureCalls.Add(1)
		if f.signatureWait != nil {
			select {
			case <-f.signatureWait:
			case <-r.Context().Done():
				return
			}
		}
		if f.unavailable.Load() {
			json.NewEncoder(w).Encode(map[string]string{"error_code": "pending", "message": "Try later"})
			return
		}
		if status := f.signatureStatus.Load(); status != 0 {
			w.WriteHeader(int(status))
			return
		}
		id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		f.mu.Lock()
		sig := f.signatures[id]
		f.mu.Unlock()
		json.NewEncoder(w).Encode(map[string]any{
			"signature_kind":  sig.Kind,
			"text":            sig.SignedText,
			"signature":       sig.Signature,
			"signing_algo":    sig.Signer.SigningAlgo,
			"signing_address": sig.Signer.SigningAddress,
		})
	default:
		http.NotFound(w, r)
	}
}

func replicaQuote(quote QuoteVerificationResult, outcome string) string {
	if outcome == "unavailable" {
		return "unavailable"
	}
	quote.DebugEnabled = outcome == "debug"
	encoded, _ := json.Marshal(quote)
	return string(encoded)
}

func fakeQuote(ctx context.Context, raw string) (QuoteVerificationResult, error) {
	if raw == "unavailable" {
		return QuoteVerificationResult{}, &Error{Code: "quote.collateral_unavailable", Retryable: true}
	}
	var q QuoteVerificationResult
	e := json.Unmarshal([]byte(raw), &q)
	return q, e
}

func fakeClient(t *testing.T, handler http.Handler, modify func(*InferenceOptions)) (*InferenceClient, *httptest.Server) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	o := InferenceOptions{
		E2EEVersion:         E2EEVersion3,
		ClientOptions:       ClientOptions{APIKey: "test", BaseURL: server.URL + "/v1"},
		DisableTLSBinding:   true,
		GatewayVerification: VerificationOptions{CPU: CPUVerifiers{Intel: fakeQuote}},
		ModelVerification:   VerificationOptions{CPU: CPUVerifiers{Intel: fakeQuote}},
	}
	if modify != nil {
		modify(&o)
	}
	c, e := NewInferenceClient(o)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	return c, server
}
func chatRequest() map[string]any {
	return map[string]any{"model": "canonical/model", "messages": []any{map[string]any{"role": "user", "content": "review"}}}
}

func writeEncodedResponse(t *testing.T, w http.ResponseWriter, body []byte, encoding string) {
	t.Helper()
	if encoding != "" {
		var compressed bytes.Buffer
		var writer io.WriteCloser
		if encoding == "gzip" {
			writer = gzip.NewWriter(&compressed)
		} else {
			writer = brotli.NewWriter(&compressed)
		}
		if _, err := writer.Write(body); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		body = compressed.Bytes()
		w.Header().Set("Content-Encoding", encoding)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	}
	_, _ = w.Write(body)
}

func (f *fakeCloud) completionSignature(request, response []byte, provider bool) CompletionSignature {
	kind := "gateway"
	text := hashText(request) + ":" + hashText(response)
	if provider {
		kind = "provider_tee"
		text = "canonical/model:" + text
	}
	return CompletionSignature{Kind: kind, SignedText: text, Signature: f.sign(text), Signer: f.a.Signer}
}

func writeChunkedResponse(w http.ResponseWriter, body []byte, streaming bool, status int) {
	contentType := "application/json"
	if streaming {
		contentType = "text/event-stream"
	}
	w.Header().Set("Content-Type", contentType)
	if status != 0 {
		w.WriteHeader(status)
	}
	for i := 0; i < len(body); i += 7 {
		w.Write(body[i:min(i+7, len(body))])
		w.(http.Flusher).Flush()
	}
}

func typedChatRequest() ChatCompletionsNewParams {
	return ChatCompletionsNewParams{Model: "canonical/model", Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage("review")}}
}

func fixtureJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type streamReceiptCase struct {
	Name, Ending string
	Error        string
}

func streamReceiptCases(t *testing.T, endpoint string) []streamReceiptCase {
	t.Helper()
	data, err := os.ReadFile("../test-fixtures/stream-receipts.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases map[string][]streamReceiptCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases[endpoint]) == 0 {
		t.Fatalf("missing %s stream cases", endpoint)
	}
	return cases[endpoint]
}
