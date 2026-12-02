package nearai

import (
	"bytes"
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
	"net/http/httptrace"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cloudflare/circl/hpke"
)

type fakeCloud struct {
	authorization   string
	expectedHost    string
	encrypt         bool
	streamBody      string
	encoding        string
	t               *testing.T
	a               Attestation
	q               QuoteVerificationResult
	ohttp           *OHTTPAttestation
	priv            ed25519.PrivateKey
	mu              sync.Mutex
	signatureStatus atomic.Int32
	signatureCalls  atomic.Int32
	unavailable     atomic.Bool
	signatureWait   <-chan struct{}
	signatures      map[string]CompletionSignature
	next            int
	metadata        atomic.Int32
	attestations    atomic.Int32
	modelReports    atomic.Int32
	chats           atomic.Int32
	dropChatAt      int32
	extraModel      bool
	sharedModel     bool
	emptyModels     bool
	gatewayReceipt  bool
	badSharedModel  bool
	missingModelKey bool
	tee             bool
	direct          bool
	stream          bool
	tamper          bool
	badModel        bool
	slow            <-chan struct{}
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

func (f *fakeCloud) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/v1/chat/completions" && r.Header.Get("Accept-Encoding") != "identity" {
		f.t.Errorf("Chat did not force identity encoding")
	}
	if f.expectedHost != "" && r.Host != f.expectedHost {
		f.t.Errorf("unexpected authority %q", r.Host)
	}
	if strings.HasSuffix(r.URL.Path, "/attestation/report") && (f.direct || !r.URL.Query().Has("model")) {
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
		provider := "proxy"
		if f.tee {
			provider = "vllm"
		}
		json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]any{"providerType": provider, "attestationSupported": f.tee}})
	case strings.HasSuffix(r.URL.Path, "/attestation/report"):
		f.attestations.Add(1)
		if f.slow != nil {
			<-f.slow
		}
		n := r.URL.Query().Get("nonce")
		nb, _ := unhex(n)
		report := append([]byte(nil), f.q.ReportData...)
		copy(report[32:], nb)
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
		if f.a.ComposeManagerAttestation != nil && (f.direct || r.URL.Query().Get("model") != "") {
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
		if f.direct {
			a["model_name"] = "canonical/model"
			root := maps.Clone(a)
			root["all_attestations"] = []any{a}
			json.NewEncoder(w).Encode(root)
		} else if r.URL.Query().Get("model") != "" {
			generation := f.modelReports.Add(1)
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
			if f.extraModel {
				other := maps.Clone(a)
				other["signing_address"] = strings.Repeat("22", 32)
				other["signing_public_key"] = other["signing_address"]
				report := append([]byte(nil), q.ReportData...)
				for i := 0; i < 32; i++ {
					report[i] = 0x22
				}
				otherQuote := q
				otherQuote.ReportData = report
				encoded, _ := json.Marshal(otherQuote)
				other["intel_quote"] = string(encoded)
				other["report_data"] = hex.EncodeToString(report)
				if f.sharedModel {
					items = slices.Insert(items, 1, any(other))
				} else {
					items = append([]any{other}, items...)
				}
			}

			if f.badModel {
				bad := map[string]any{}
				for k, v := range a {
					bad[k] = v
				}
				bad["signing_address"] = strings.Repeat("22", 32)
				items = append(items, bad)
			}
			if f.emptyModels {
				items = []any{}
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
			if r.Header.Get("X-Signing-Algo") != "ed25519" {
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
		id := "chat-" + itoa(f.next)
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
			aad, err := requestAAD(Ed25519, r.Header.Get("X-Client-Pub-Key"))
			if err != nil {
				f.t.Fatal(err)
			}
			message, err := decryptTextWithAAD(content, e2eeKey{algo: Ed25519, secret: secret}, fieldAAD(aad, "messages[].content"))
			if err != nil || message != "review" {
				f.t.Errorf("E2EE request: %q %v", message, err)
			}
			encrypted, err := encryptText("answer", E2EEModelKey{Ed25519, r.Header.Get("X-Client-Pub-Key")})
			if err != nil {
				f.t.Error(err)
			}
			reply = strings.ReplaceAll(reply, "answer", encrypted)
		}
		if f.streamBody != "" {
			reply = f.streamBody
		}
		kind := "gateway"
		text := hashText(body) + ":" + hashText([]byte(reply))
		if f.tee && !f.gatewayReceipt {
			kind = "provider_tee"
			text = "canonical/model:" + text
		}
		sig := CompletionSignature{kind, text, hex.EncodeToString(ed25519.Sign(f.priv, []byte(text))), f.a.Signer}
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
func fakeQuote(ctx context.Context, raw string) (QuoteVerificationResult, error) {
	var q QuoteVerificationResult
	e := json.Unmarshal([]byte(raw), &q)
	return q, e
}
func TestRejectedGatewayDoesNotFetchModelReports(t *testing.T) {
	fixture := newFakeCloud(t)
	fixture.tee = true
	client, _ := fakeClient(t, fixture, func(options *InferenceOptions) {
		options.GatewayVerification.QuoteVerifier = func(context.Context, string) (QuoteVerificationResult, error) {
			return QuoteVerificationResult{}, failure("policy.debug_enabled", nil)
		}
	})
	if _, err := client.Verify(context.Background(), "canonical/model"); err == nil {
		t.Fatal("expected Gateway verification rejection")
	}
	if fixture.attestations.Load() != 1 || fixture.chats.Load() != 0 {
		t.Fatal("rejected Gateway was used for further requests")
	}
}

func TestGatewayOHTTPVerificationPrecedesAuthenticatedRequests(t *testing.T) {
	pub, _, err := hpke.KEM_X25519_HKDF_SHA256.Scheme().GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	key, err := pub.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	validConfig := append([]byte{1, 0, 32}, key...)
	validConfig = append(validConfig, 0, 4, 0, 1, 0, 1)
	for _, tc := range []struct{ name, code string }{
		{"missing", "ohttp.attestation_required"},
		{"invalid_signature", "ohttp.signature_invalid"},
		{"invalid_config", "ohttp.key_config_invalid"},
		{"valid", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newFakeCloud(t)
			fixture.tee = true
			if tc.name != "missing" {
				config := validConfig
				if tc.name == "invalid_config" {
					config = []byte("invalid")
				}
				fixture.ohttp = &OHTTPAttestation{
					SigningAlgo: Ed25519,
					SigningKey:  fixture.a.Signer.SigningAddress,
					KeyConfig:   hex.EncodeToString(config),
					Signature:   hex.EncodeToString(ed25519.Sign(fixture.priv, config)),
				}
				if tc.name == "invalid_signature" {
					fixture.ohttp.Signature = strings.Repeat("00", ed25519.SignatureSize)
				}
			}
			client, _ := fakeClient(t, fixture, func(options *InferenceOptions) {
				options.OHTTP = true
			})
			session, err := client.getSession(context.Background(), "canonical/model")
			if tc.code != "" {
				requireCode(t, err, tc.code)
				if fixture.metadata.Load() != 0 || fixture.attestations.Load() != 1 {
					t.Fatalf("invalid OHTTP evidence allowed authenticated preflight: metadata=%d reports=%d", fixture.metadata.Load(), fixture.attestations.Load())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := session.transport.(*ohttpTransport); !ok {
				t.Fatal("valid OHTTP configuration was not installed")
			}
			if fixture.metadata.Load() != 1 || fixture.attestations.Load() != 2 || len(session.result.Models) != 1 {
				t.Fatal("valid OHTTP evidence did not allow authenticated model verification")
			}
		})
	}
}

func fakeClient(t *testing.T, f *fakeCloud, modify func(*InferenceOptions)) (*InferenceClient, *httptest.Server) {
	t.Helper()
	server := httptest.NewServer(f)
	o := InferenceOptions{
		DisableE2EE:         true,
		ClientOptions:       ClientOptions{APIKey: "test", BaseURL: server.URL + "/v1"},
		DisableTLSBinding:   true,
		GatewayVerification: VerificationOptions{QuoteVerifier: fakeQuote},
		ModelVerification:   VerificationOptions{QuoteVerifier: fakeQuote},
	}
	if modify != nil {
		modify(&o)
	}
	c, e := NewInferenceClient(o)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close(); server.Close() })
	return c, server
}
func chatRequest() map[string]any {
	return map[string]any{"model": "canonical/model", "messages": []any{map[string]any{"role": "user", "content": "review"}}}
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
				if _, err := client.CreateChatCompletion(ctx, chatRequest()); err != nil {
					t.Fatal(err)
				}

				var reused atomic.Bool
				ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
					GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused) },
				})
				_, err := client.CreateChatCompletion(ctx, chatRequest())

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

func TestClientPreflightAndSignature(t *testing.T) {
	for _, tee := range []bool{false, true} {
		for _, stream := range []bool{false, true} {
			t.Run(itoa(boolInt(tee))+itoa(boolInt(stream)), func(t *testing.T) {
				f := newFakeCloud(t)
				f.tee = tee
				f.stream = stream
				c, _ := fakeClient(t, f, nil)
				first, e := c.Verify(context.Background(), "canonical/model")
				if e != nil {
					t.Fatal(e)
				}
				second, e := c.Verify(context.Background(), "canonical/model")
				if e != nil || !first.VerifiedAt.Equal(second.VerifiedAt) {
					t.Fatal("cache not reused")
				}
				if first.Gateway != nil {
					first.Gateway.Signer.SigningAddress = "mutated"
				}
				body, _ := json.Marshal(chatRequest())
				req, _ := http.NewRequest("POST", c.BaseURL()+"chat/completions", bytes.NewReader(body))
				req.Header.Set("Authorization", "Bearer wrong")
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
				if verified.ID != "chat-1" || verified.CompletionID != verified.ID {
					t.Fatal("receipt ID alias mismatch")
				}
				want := "gateway"
				if tee {
					want = "provider_tee"
				}
				if verified.SignatureKind != want {
					t.Fatal(verified)
				}
				expected := int32(1)
				if tee {
					expected = 2
				}
				if f.attestations.Load() != expected {
					t.Fatal("preflight cache missed")
				}
			})
		}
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
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeCloud(t)
			f.tee, f.stream, f.tamper = tc.tee, tc.stream, tc.tamper
			c, _ := fakeClient(t, f, nil)
			body, _ := json.Marshal(chatRequest())
			req, _ := http.NewRequest("POST", c.BaseURL()+"chat/completions", bytes.NewReader(body))
			res, err := c.HTTPClient().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, err = io.ReadAll(res.Body)
			res.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			c.mu.Lock()
			record := c.responses["chat-1"]
			expires := record.expires
			c.mu.Unlock()
			first, firstErr := c.VerifyResponse(context.Background(), "chat-1")
			if tc.tamper {
				requireCode(t, firstErr, "signature.payload_mismatch")
			} else if firstErr != nil {
				t.Fatal(firstErr)
			}
			second, secondErr := c.VerifyResponse(context.Background(), "chat-1")
			if secondErr != firstErr || !reflect.DeepEqual(first, second) || f.signatureCalls.Load() != 1 {
				t.Fatal("terminal verification result was not reused")
			}
			c.mu.Lock()
			retained := c.responses["chat-1"]
			released := retained == record && record.request == nil && record.response == nil && record.session == nil
			unchangedExpiry := record.expires.Equal(expires)
			c.prune(expires)
			c.mu.Unlock()
			if !released || !unchangedExpiry {
				t.Fatal("terminal record retained captured bodies or changed its lifetime")
			}
			_, err = c.VerifyResponse(context.Background(), "chat-1")
			requireCode(t, err, "api.completion_not_found")
		})
	}
}

func TestClearResponseCachePreservesSession(t *testing.T) {
	for _, tee := range []bool{false, true} {
		t.Run(fmt.Sprintf("tee=%t", tee), func(t *testing.T) {
			f := newFakeCloud(t)
			f.tee = tee
			c, _ := fakeClient(t, f, nil)
			ctx := context.Background()
			if _, err := c.CreateChatCompletion(ctx, chatRequest()); err != nil {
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
			if _, err := c.CreateChatCompletion(ctx, chatRequest()); err != nil {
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

func TestClientCompressedResponses(t *testing.T) {
	for _, encoding := range []string{"gzip", "br"} {
		for _, stream := range []bool{false, true} {
			t.Run(encoding+"/stream="+fmt.Sprint(stream), func(t *testing.T) {
				f := newFakeCloud(t)
				f.encoding, f.stream = encoding, stream
				c, _ := fakeClient(t, f, nil)
				body, _ := json.Marshal(chatRequest())
				req, _ := http.NewRequest("POST", c.BaseURL()+"chat/completions", bytes.NewReader(body))
				res, err := c.HTTPClient().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				if _, err = io.ReadAll(res.Body); err != nil {
					t.Fatal(err)
				}
				if res.Header.Get("Content-Encoding") != "" || res.Header.Get("Content-Length") != "" {
					t.Fatal("decoded response retained compressed headers")
				}
				if _, err = c.VerifyResponse(context.Background(), "chat-1"); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestGatewaySharedSignerReportsSurviveResponseAndCache(t *testing.T) {
	f := newFakeCloud(t)
	f.tee, f.sharedModel, f.extraModel = true, true, true
	f.q.AdvisoryIDs = []string{"original"}
	var deployments []string
	client, _ := fakeClient(t, f, func(o *InferenceOptions) {
		o.DeploymentPolicy = func(_ context.Context, _ string, deployment MeasuredDeployment) error {
			deployments = append(deployments, deployment.AppCompose)
			return nil
		}
	})
	ctx := context.Background()
	before, err := client.Verify(ctx, "canonical/model")
	if err != nil {
		t.Fatal(err)
	}
	if len(before.Models) != 3 || len(deployments) != 3 || deployments[0] == deployments[2] || before.Models[0].Signer == before.Models[1].Signer {
		t.Fatalf("expected three verified reports with two keys and distinct deployments: %#v %v", before.Models, deployments)
	}
	expected := []VerifiedAttestation{before.Models[0], before.Models[2]}
	if _, err = client.CreateChatCompletion(ctx, chatRequest()); err != nil {
		t.Fatal(err)
	}
	// Expire the session without sleeping, then fetch new evidence before verifying
	// the receipt. It must keep the complete signer group from the request snapshot.
	client.mu.Lock()
	client.sessions["canonical/model"].expires = time.Time{}
	client.mu.Unlock()
	refreshed, err := client.Verify(ctx, "canonical/model")
	if err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(refreshed.Models, before.Models) || f.modelReports.Load() != 2 {
		t.Fatal("fixture did not refresh the model evidence")
	}
	first, err := client.VerifyResponse(ctx, "chat-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Attestations) != 2 || first.Attestations[0].InstanceID != "instance-0" || first.Attestations[1].InstanceID != "instance-1" || first.Attestation == nil {
		t.Fatalf("response lost shared-signer reports: %#v", first)
	}
	if !reflect.DeepEqual(first.Attestations, expected) || !reflect.DeepEqual(*first.Attestation, before.Models[0]) {
		t.Fatal("response did not retain the preflight evidence and compatibility representative")
	}
	cached, err := client.VerifyResponse(ctx, "chat-1")
	if err != nil {
		t.Fatal(err)
	}
	after, err := client.Verify(ctx, "canonical/model")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cached.Attestations, expected) || !reflect.DeepEqual(after.Models, refreshed.Models) || !reflect.DeepEqual(*cached.Attestation, before.Models[0]) {
		t.Fatal("cached receipts must retain their original preflight evidence")
	}
	if f.attestations.Load() != 4 || f.signatureCalls.Load() != 1 || len(deployments) != 6 {
		t.Fatal("cached verification refetched evidence or reran policy")
	}
}

func TestGatewayStreamReceiptKeepsGatewayEvidenceWithAttestedModels(t *testing.T) {
	f := newFakeCloud(t)
	f.tee, f.sharedModel, f.stream, f.gatewayReceipt = true, true, true, true
	client, _ := fakeClient(t, f, nil)
	ctx := context.Background()
	preflight, err := client.Verify(ctx, "canonical/model")
	if err != nil || len(preflight.Models) != 2 {
		t.Fatalf("model preflight: %#v %v", preflight, err)
	}
	request := chatRequest()
	request["stream"] = true
	body, _ := json.Marshal(request)
	req, _ := http.NewRequestWithContext(ctx, "POST", client.BaseURL()+"chat/completions", bytes.NewReader(body))
	response, err := client.HTTPClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := client.VerifyResponse(ctx, "chat-1")
	if err != nil {
		t.Fatal(err)
	}
	if receipt.SignatureKind != "gateway" || len(receipt.Attestations) != 0 || !reflect.DeepEqual(receipt.Attestation, preflight.Gateway) {
		t.Fatalf("gateway receipt did not retain gateway-only evidence: %#v", receipt)
	}
}

func TestGatewayRejectsUnacceptedSharedSignerReportBeforeChat(t *testing.T) {
	for _, name := range []string{"policy", "evidence"} {
		t.Run(name, func(t *testing.T) {
			f := newFakeCloud(t)
			f.tee, f.sharedModel = true, true
			f.badSharedModel = name == "evidence"
			client, _ := fakeClient(t, f, func(o *InferenceOptions) {
				if name == "policy" {
					o.DeploymentPolicy = func(_ context.Context, _ string, deployment MeasuredDeployment) error {
						if deployment.AppCompose != f.a.AppCompose {
							return failure("test.second_deployment_rejected", nil)
						}
						return nil
					}
				}
			})
			_, err := client.CreateChatCompletion(context.Background(), chatRequest())
			if name == "evidence" {
				requireCode(t, err, "policy.debug_enabled")
			} else {
				requireCode(t, err, "provenance.verification_failed")
			}
			if f.chats.Load() != 0 {
				t.Fatal("sent Chat before every shared-signer deployment was accepted")
			}
		})
	}
}

func TestGatewayReceiptRejectsDifferentPreflightVerifiedKey(t *testing.T) {
	f := newFakeCloud(t)
	f.tee, f.extraModel = true, true
	client, _ := fakeClient(t, f, nil)
	ctx := context.Background()
	verified, err := client.Verify(ctx, "canonical/model")
	if err != nil {
		t.Fatal(err)
	}
	if len(verified.Models) != 2 || verified.Models[0].Signer == f.a.Signer || verified.Models[1].Signer != f.a.Signer {
		t.Fatal("fixture must select a key different from the response signer")
	}
	if _, err = client.CreateChatCompletion(ctx, chatRequest()); err != nil {
		t.Fatal(err)
	}
	_, err = client.VerifyResponse(ctx, "chat-1")
	requireCode(t, err, "signature.signer_mismatch")
}

func TestClientDeploymentPoliciesReceiveManagerEvidence(t *testing.T) {
	f := newFakeCloud(t)
	f.tee = true
	fixture := loadManagerFixture(t)
	f.a.ComposeManagerAttestation = &ComposeManagerAttestation{Actions: fixture.Actions, ActionsHash: fixture.ActionsHash, EventLog: f.a.EventLog}
	var calls []string
	check := func(name string, deployment MeasuredDeployment) {
		t.Helper()
		if deployment.ComposeManager == nil || !reflect.DeepEqual(deployment.ComposeManager.Actions, fixture.Actions) {
			t.Error("callback did not receive authenticated manager actions")
		}
		calls = append(calls, name)
	}
	client, _ := fakeClient(t, f, func(opts *InferenceOptions) {
		opts.ModelVerification.DeploymentVerifier = func(_ context.Context, deployment MeasuredDeployment) error {
			check("verifier", deployment)
			return nil
		}
		opts.DeploymentPolicy = func(_ context.Context, model string, deployment MeasuredDeployment) error {
			if model != "canonical/model" {
				t.Error("wrong policy model")
			}
			check("policy", deployment)
			return nil
		}
	})
	result, err := client.Verify(context.Background(), "canonical/model")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(calls, []string{"verifier", "policy"}) || result.Models[0].DeploymentProvenance != "verified" {
		t.Fatal("deployment policy order or result changed", calls)
	}
}

func TestClientRejectsTamperingAndUnsupportedPrivacy(t *testing.T) {
	t.Run("tampered reply", func(t *testing.T) {
		f := newFakeCloud(t)
		f.tamper = true
		c, _ := fakeClient(t, f, nil)
		if _, e := c.CreateChatCompletion(context.Background(), chatRequest()); e != nil {
			t.Fatal(e)
		}
		_, e := c.VerifyResponse(context.Background(), "chat-1")
		requireCode(t, e, "signature.payload_mismatch")
	})
	for _, name := range []string{"E2EE", "model policy", "invalid second model", "empty model reports"} {
		t.Run(name, func(t *testing.T) {
			f := newFakeCloud(t)
			if name == "invalid second model" {
				f.tee = true
				f.badModel = true
			}
			if name == "empty model reports" {
				f.tee, f.emptyModels = true, true
			}
			c, _ := fakeClient(t, f, func(o *InferenceOptions) {
				if name == "E2EE" {
					o.E2EE = true
				}
				if name == "model policy" {
					o.ModelVerification.Policy.RequireGPUEvidence = true
				}
			})
			_, e := c.CreateChatCompletion(context.Background(), chatRequest())
			if name == "empty model reports" {
				requireCode(t, e, "policy.model_attestation_required")
			}
			if e == nil || f.chats.Load() != 0 {
				t.Fatalf("privacy admission: %v chats=%d", e, f.chats.Load())
			}
		})
	}
}
func TestSharedVerificationCancellation(t *testing.T) {
	f := newFakeCloud(t)
	release := make(chan struct{})
	f.slow = release
	c, _ := fakeClient(t, f, nil)
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, e := c.Verify(ctx, "canonical/model"); first <- e }()
	deadline := time.Now().Add(time.Second)
	for f.attestations.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	second := make(chan error, 1)
	go func() { _, e := c.Verify(context.Background(), "canonical/model"); second <- e }()
	cancel()
	if e := <-first; e != context.Canceled {
		t.Fatal(e)
	}
	close(release)
	if e := <-second; e != nil {
		t.Fatal(e)
	}
	if f.attestations.Load() != 1 {
		t.Fatal("duplicate verification")
	}
}
func TestRefreshCachedModelAttestation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const model = "canonical/model"
		f := newFakeCloud(t)
		f.tee, f.sharedModel = true, true
		c, err := NewInferenceClient(InferenceOptions{
			ClientOptions:       ClientOptions{BaseURL: "http://gateway.test/v1", APIKey: "test", HTTPClient: &http.Client{Transport: f}},
			DisableTLSBinding:   true,
			GatewayVerification: VerificationOptions{QuoteVerifier: fakeQuote},
			ModelVerification:   VerificationOptions{QuoteVerifier: fakeQuote},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		verified := func(result AttestationVerificationResult, err error) []VerifiedAttestation {
			t.Helper()
			if err != nil {
				t.Error(err)
			}
			return result.Models
		}

		original := verified(c.Verify(t.Context(), model))
		other := verified(c.Verify(t.Context(), "other/model"))
		release := make(chan struct{})
		f.slow = release
		refresh := VerifyOptions{ForceRefresh: true}
		results := make(chan []VerifiedAttestation, 2)
		for range 2 {
			go func() {
				results <- verified(c.VerifyWithOptions(t.Context(), model, refresh))
			}()
		}
		synctest.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		cached := verified(c.Verify(ctx, model))
		close(release)
		fresh, joined := <-results, <-results
		if !reflect.DeepEqual(cached, original) || reflect.DeepEqual(fresh, original) || !reflect.DeepEqual(joined, fresh) {
			t.Fatal("ordinary callers should see the original reports and both refreshes should see the new reports")
		}
		if !reflect.DeepEqual(verified(c.Verify(t.Context(), model)), fresh) ||
			!reflect.DeepEqual(verified(c.Verify(t.Context(), "other/model")), other) || f.modelReports.Load() != 3 {
			t.Fatal("refresh did not replace only the selected model's reports")
		}

		f.badSharedModel = true
		if _, err := c.VerifyWithOptions(t.Context(), model, refresh); err == nil {
			t.Fatal("refresh accepted a rejected quote")
		}
		if !reflect.DeepEqual(verified(c.Verify(t.Context(), model)), fresh) {
			t.Fatal("failed refresh lost the last verified reports")
		}
		f.badSharedModel = false
		retried := verified(c.VerifyWithOptions(t.Context(), model, refresh))
		if reflect.DeepEqual(retried, fresh) || f.modelReports.Load() != 5 {
			t.Fatal("retry did not verify fresh reports")
		}
	})
}

func TestZeroTTLAndResponseExpiry(t *testing.T) {
	f := newFakeCloud(t)
	zero := time.Duration(0)
	c, _ := fakeClient(t, f, func(o *InferenceOptions) { o.AttestationTTL = &zero; o.ResponseTTL = &zero })
	for i := 0; i < 2; i++ {
		if _, e := c.Verify(context.Background(), "canonical/model"); e != nil {
			t.Fatal(e)
		}
	}
	if f.attestations.Load() != 2 {
		t.Fatal("zero TTL cached")
	}
	if _, e := c.CreateChatCompletion(context.Background(), chatRequest()); e != nil {
		t.Fatal(e)
	}
	if len(c.responses) != 0 {
		t.Fatal("zero response TTL retained receipt bytes")
	}
	_, e := c.VerifyResponse(context.Background(), "chat-1")
	requireCode(t, e, "api.completion_not_found")
}
func TestPinnedTLSRejectsBeforeSending(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); io.WriteString(w, "ok") }))
	defer server.Close()
	base := server.Client().Transport.(*http.Transport)
	base = base.Clone()
	base.TLSClientConfig.InsecureSkipVerify = false
	base.TLSClientConfig.RootCAs = server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	// httptest's client trusts its certificate through RootCAs.
	transport, e := NewPinnedTransport(base, strings.Repeat("00", 32))
	if e != nil {
		t.Fatal(e)
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	if _, e = client.Get(server.URL); e == nil {
		t.Fatal("wrong pin accepted")
	}
	if requests.Load() != 0 {
		t.Fatal("request sent before pin checked")
	}
}
func TestUnconsumedStreamCannotVerify(t *testing.T) {
	for _, encoding := range []string{"", "gzip", "br"} {
		t.Run(encoding, func(t *testing.T) {
			f := newFakeCloud(t)
			f.stream, f.encoding = true, encoding
			c, _ := fakeClient(t, f, nil)
			body, _ := json.Marshal(chatRequest())
			req, _ := http.NewRequest("POST", c.BaseURL()+"chat/completions", bytes.NewReader(body))
			res, e := c.HTTPClient().Do(req)
			if e != nil {
				t.Fatal(e)
			}
			res.Body.Close()
			_, e = c.VerifyResponse(context.Background(), "chat-1")
			requireCode(t, e, "api.completion_not_found")
		})
	}
}

func TestSuccessfulE2EEInference(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(itoa(boolInt(stream)), func(t *testing.T) {
			f := newFakeCloud(t)
			f.tee = true
			f.sharedModel, f.extraModel = true, true
			f.encrypt = true
			f.stream = stream
			c, _ := fakeClient(t, f, func(o *InferenceOptions) { o.E2EE = true })
			preflight, e := c.Verify(context.Background(), "canonical/model")
			if e != nil || len(preflight.Models) != 3 {
				t.Fatalf("model preflight: %#v %v", preflight, e)
			}
			body, _ := json.Marshal(chatRequest())
			req, _ := http.NewRequest("POST", c.BaseURL()+"chat/completions", bytes.NewReader(body))
			res, e := c.HTTPClient().Do(req)
			if e != nil {
				t.Fatal(e)
			}
			visible, e := io.ReadAll(res.Body)
			res.Body.Close()
			if e != nil || !bytes.Contains(visible, []byte("answer")) {
				t.Fatalf("response=%s err=%v", visible, e)
			}
			receipt, e := c.VerifyResponse(context.Background(), "chat-1")
			if e != nil {
				t.Fatal(e)
			}
			if !reflect.DeepEqual(receipt.Attestations, []VerifiedAttestation{preflight.Models[0], preflight.Models[2]}) {
				t.Fatal("E2EE response did not retain every report for the selected signer")
			}
		})
	}
}

func TestDirectClientE2EEDefaultAndOptOut(t *testing.T) {
	for _, e2ee := range []bool{false, true} {
		name := "explicit plaintext"
		if e2ee {
			name = "default E2EE"
		}
		t.Run(name, func(t *testing.T) {
			f := newFakeCloud(t)
			f.tee, f.direct, f.encrypt = true, true, e2ee
			server := httptest.NewServer(f)
			defer server.Close()
			opts := DirectInferenceOptions{InferenceOptions: InferenceOptions{
				ClientOptions:     ClientOptions{APIKey: "test", BaseURL: server.URL + "/v1"},
				ModelVerification: VerificationOptions{QuoteVerifier: fakeQuote},
			}}
			opts.InferenceOptions.DisableE2EE = !e2ee
			client, err := NewDirectInferenceClient(opts)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			body, err := client.CreateChatCompletion(context.Background(), chatRequest())
			if err != nil || !bytes.Contains(body, []byte("answer")) {
				t.Fatalf("response=%s err=%v", body, err)
			}
			if _, err := client.VerifyResponse(context.Background(), "chat-1"); err != nil {
				t.Fatal(err)
			}
			if f.attestations.Load() != 1 {
				t.Fatal("expected model preflight")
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
				GatewayVerification: VerificationOptions{QuoteVerifier: fakeQuote},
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

func TestChatStreamReceipt(t *testing.T) {
	const start = "data: {\"id\":\"chat-1\",\"choices\":[]}\n\n"
	for _, tc := range []struct {
		name, ending string
		valid        bool
	}{
		{"normal EOF", "data: {\"id\":\"chat-1\",\"choices\":[]}\n\n", true},
		{"DONE with trailing bytes", "data: [DONE]\n\ndata: not-json\n\n", true},
		{"conflicting response ID", "data: {\"id\":\"other\",\"choices\":[]}\n\n", false},
		{"stream error", "event: error\ndata: {\"type\":\"error\",\"error\":{\"message\":\"failed\"}}\n\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, e2ee := range []bool{false, true} {
				f := newFakeCloud(t)
				f.tee, f.stream, f.encrypt = true, true, e2ee
				f.streamBody = start + tc.ending
				c, _ := fakeClient(t, f, func(o *InferenceOptions) { o.E2EE = e2ee })
				body := chatRequest()
				body["stream"] = true
				raw, _ := json.Marshal(body)
				req, _ := http.NewRequest("POST", c.BaseURL()+"chat/completions", bytes.NewReader(raw))
				res, err := c.HTTPClient().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_, readErr := io.ReadAll(res.Body)
				res.Body.Close()
				receipt, err := c.VerifyResponse(context.Background(), "chat-1")
				if tc.valid {
					if readErr != nil || err != nil || receipt.ID != "chat-1" || f.signatureCalls.Load() != 1 {
						t.Fatalf("E2EE=%v: read=%v, receipt=%+v, err=%v", e2ee, readErr, receipt, err)
					}
				} else {
					requireCode(t, readErr, "api.invalid_response")
					requireCode(t, err, "api.completion_not_found")
					if f.signatureCalls.Load() != 0 {
						t.Fatal("invalid stream fetched a signature")
					}
				}
			}
		})
	}
}

func TestVerificationRetriesTransientSignatureStatus(t *testing.T) {
	for _, status := range []int{404, 425, 200} {
		t.Run(itoa(status), func(t *testing.T) {
			f := newFakeCloud(t)
			c, _ := fakeClient(t, f, nil)
			if _, err := c.CreateChatCompletion(context.Background(), chatRequest()); err != nil {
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
			c.mu.Lock()
			record := c.responses["chat-1"]
			retained := len(record.request) > 0 && len(record.response) > 0 && record.session != nil
			c.mu.Unlock()
			if !retained {
				t.Fatal("retryable verification discarded captured bodies")
			}
			f.signatureStatus.Store(0)
			f.unavailable.Store(false)
			if _, err := c.VerifyResponse(context.Background(), "chat-1"); err != nil {
				t.Fatal(err)
			}
			if f.signatureCalls.Load() != 2 {
				t.Fatal("signature was not fetched again")
			}
			c.mu.Lock()
			released := record.request == nil && record.response == nil && record.session == nil
			c.mu.Unlock()
			if !released {
				t.Fatal("successful retry retained captured bodies")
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
	if _, err := c.CreateChatCompletion(context.Background(), chatRequest()); err != nil {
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
	c.mu.Lock()
	record := c.responses["chat-1"]
	retained := len(record.request) > 0 && len(record.response) > 0 && record.session != nil
	c.mu.Unlock()
	if !retained {
		t.Fatal("canceled waiter discarded shared verification bodies")
	}
	release()
	if err := <-second; err != nil {
		t.Fatal(err)
	}
	if f.signatureCalls.Load() != 1 {
		t.Fatal("shared verification fetched the signature again")
	}
	c.mu.Lock()
	released := record.request == nil && record.response == nil && record.session == nil
	c.mu.Unlock()
	if !released {
		t.Fatal("completed shared verification retained captured bodies")
	}
}

func TestReceiptCacheCopiesBytesAndExpires(t *testing.T) {
	c, err := NewInferenceClient(InferenceOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	request, response := []byte("req"), []byte("res")
	if err = c.register("first", request, response, nil, false, 0); err != nil {
		t.Fatal(err)
	}
	request[0], response[0] = 'X', 'X'
	c.mu.Lock()
	first := c.responses["first"]
	c.mu.Unlock()
	if string(first.request) != "req" || string(first.response) != "res" {
		t.Fatal("caller mutated retained receipt")
	}
	// New completions keep earlier receipts available until their TTL expires.
	for i := 0; i < 128; i++ {
		if err = c.register(fmt.Sprint(i), []byte("req"), []byte("res"), nil, false, 0); err != nil {
			t.Fatal(err)
		}
	}
	c.mu.Lock()
	retained := c.responses["first"] != nil && len(c.responses) == 129
	for _, record := range c.responses {
		record.expires = time.Now().Add(-time.Second)
	}
	c.mu.Unlock()
	if !retained {
		t.Fatal("unexpired receipts were discarded")
	}
	if err = c.register("after-expiry", []byte("req"), []byte("res"), nil, false, 0); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	remaining := len(c.responses)
	c.mu.Unlock()
	if remaining != 1 {
		t.Fatal("expired receipt retained")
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

func TestAutomaticE2EEUsesVerifiedModelEvidence(t *testing.T) {
	for _, tee := range []bool{false, true} {
		for _, disable := range []bool{false, true} {
			for _, stream := range []bool{false, true} {
				t.Run(fmt.Sprintf("tee=%t/disable=%t/stream=%t", tee, disable, stream), func(t *testing.T) {
					f := newFakeCloud(t)
					f.tee, f.encrypt, f.stream = tee, tee && !disable, stream
					c, _ := fakeClient(t, f, func(o *InferenceOptions) { o.DisableE2EE = disable })

					request := chatRequest()
					request["stream"] = stream
					body, _ := json.Marshal(request)
					req, _ := http.NewRequest("POST", c.BaseURL()+"chat/completions", bytes.NewReader(body))
					res, err := c.HTTPClient().Do(req)
					if err != nil {
						t.Fatal(err)
					}
					visible, err := io.ReadAll(res.Body)
					res.Body.Close()
					if err != nil || !bytes.Contains(visible, []byte("answer")) {
						t.Fatalf("response=%s err=%v", visible, err)
					}
					if _, err := c.VerifyResponse(context.Background(), "chat-1"); err != nil {
						t.Fatal(err)
					}
				})
			}
		}
	}
}
