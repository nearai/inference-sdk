package nearai

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// The two replicas share a signing key but have different X-Wing keys.
type pqCloud struct {
	replicas                                  [2]string
	t                                         *testing.T
	algo                                      SigningAlgo
	gateway, model                            *mldsa.PrivateKey
	keys                                      map[string]hpke.PrivateKey
	report                                    Attestation
	quote                                     QuoteVerificationResult
	signature                                 map[string]any
	gateways, models, posts, lookups, pending int
	rejectStatus                              int
	rejectCode                                string
	rejectSize                                int
}

func newPQCloud(t *testing.T, algo SigningAlgo) *pqCloud {
	t.Helper()
	params := mldsa.MLDSA65()
	if algo == MLDSA87 {
		params = mldsa.MLDSA87()
	}
	f := &pqCloud{t: t, algo: algo, keys: make(map[string]hpke.PrivateKey)}
	f.report, f.quote, _ = attestationFixture(t, Ed25519)
	var err error
	f.gateway, err = mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	f.model, err = mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		k, err := hpke.MLKEM768X25519().GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		_, pin, err := modelBinding(string(algo), "canonical/model", k.PublicKey().Bytes(), f.model.PublicKey().Bytes())
		if err != nil {
			t.Fatal(err)
		}
		f.keys[hex.EncodeToString(pin)] = k
	}
	return f
}

func (f *pqCloud) options(encrypted bool) InferenceOptions {
	return InferenceOptions{
		SigningAlgo: f.algo, E2EE: encrypted, DisableTLSBinding: true,
		ClientOptions:       ClientOptions{BaseURL: "https://gateway.test/tenant/v1", HTTPClient: &http.Client{Transport: f}},
		GatewayVerification: GatewayVerificationOptions{CPU: CPUVerifiers{Intel: fakeQuote}},
		ModelVerification:   ModelVerificationOptions{CPU: CPUVerifiers{Intel: fakeQuote}},
	}
}

func (f *pqCloud) evidence(r *http.Request, encryption hpke.PrivateKey) map[string]any {
	q := r.URL.Query()
	nonce, _ := hex.DecodeString(q.Get("nonce"))
	key := f.gateway.PublicKey().Bytes()
	data := append([]byte("nearai-gateway-key-v1\x00"+string(f.algo)+"\x00"), key...)
	if encryption != nil {
		key = f.model.PublicKey().Bytes()
		data, _, _ = modelBinding(string(f.algo), q.Get("model"), encryption.PublicKey().Bytes(), key)
	}
	digest := sha512.Sum512(append(append(data, 0), nonce...))
	quote := f.quote
	quote.ReportData = digest[:]
	raw, _ := json.Marshal(quote)
	a := map[string]any{
		"request_nonce": q.Get("nonce"), "signing_algo": f.algo, "signing_address": pqDigest(key),
		"signing_public_key": hex.EncodeToString(key), "intel_quote": string(raw),
		"report_data": hex.EncodeToString(digest[:]), "event_log": f.report.EventLog,
		"info": map[string]any{"tcb_info": map[string]string{"app_compose": f.report.AppCompose}},
	}
	if encryption != nil {
		a["model_name"], a["key_mode"] = q.Get("model"), q.Get("key_mode")
		a["encryption_public_key"] = hex.EncodeToString(encryption.PublicKey().Bytes())
	}
	return a
}

func (f *pqCloud) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	w.Header().Set("Content-Type", "application/json")
	path, ok := strings.CutPrefix(r.URL.Path, "/tenant")
	if !ok {
		f.t.Errorf("missing API prefix: %s", r.URL.Path)
	}
	switch {
	case path == "/v1/attestation/report":
		if r.URL.Query().Get("signing_algo") != string(f.algo) {
			f.t.Error("wrong report profile")
		}
		if !r.URL.Query().Has("model") {
			f.gateways++
			json.NewEncoder(w).Encode(map[string]any{"gateway_attestation": f.evidence(r, nil)})
		} else {
			f.models++
			var reports []map[string]any
			for _, key := range f.keys {
				report := f.evidence(r, key)
				switch f.replicas[len(reports)] {
				case "mismatch":
					report["signing_address"] = strings.Repeat("00", 64)
				case "unavailable":
					report["intel_quote"] = "unavailable"
				}
				reports = append(reports, report)
			}
			json.NewEncoder(w).Encode(map[string]any{"model_attestations": reports})
		}
	case strings.HasPrefix(path, "/v1/signature/"):
		f.lookups++
		if f.lookups <= f.pending {
			io.WriteString(w, `{"status":"unavailable"}`)
		} else {
			json.NewEncoder(w).Encode(f.signature)
		}
	case r.Method == http.MethodPost:
		f.posts++
		if r.Header.Get("X-Signing-Algo") != string(f.algo) || r.Header.Get("X-Client-Pub-Key") != "" {
			f.t.Error("incorrect PQ headers")
		}
		if f.rejectStatus != 0 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(f.rejectStatus)
			body := fmt.Sprintf(`{"error":{"code":%q}}`, f.rejectCode)
			fmt.Fprintf(w, "%-*s", f.rejectSize, body)
			break
		}
		request, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		response := []byte(`{"id":"body-id","choices":[],"data":[{"embedding":[1,2]}]}`)
		if path == "/v1/images/generations" {
			response = []byte(`{"id":"body-id","data":[{"b64_json":"YQ=="}]}`)
		}
		w.Header().Set("Inference-Id", "header-id")
		signer, kind := f.gateway, "gateway"
		var text []byte
		if pin := r.Header.Get("X-Model-Pub-Key"); pin != "" {
			if r.Header.Get("X-Key-Mode") != "ephemeral" || r.Header.Get("X-Encryption-Version") != "4" {
				f.t.Error("missing encryption headers")
			}
			signer, kind = f.model, "provider_tee"
			response, text = f.encryptedResponse(w, path, pin, request, response)
		} else {
			id := "body-id"
			switch path {
			case "/v1/embeddings", "/v1/images/generations":
				id = "header-id"
			}
			text, _ = pqJSON([]string{"nearai-gateway-receipt-v1", string(f.algo), pqDigest(signer.PublicKey().Bytes()), id, hashText(request), hashText(response)})
		}
		signature, err := signer.Sign(nil, text, nil)
		if err != nil {
			return nil, err
		}
		f.signature = map[string]any{"text": string(text), "signature": hex.EncodeToString(signature), "signature_kind": kind, "signing_algo": f.algo, "signing_address": pqDigest(signer.PublicKey().Bytes())}
		w.Write(response)
	default:
		f.t.Errorf("unexpected request %s", path)
		w.WriteHeader(404)
	}
	return w.Result(), nil
}

func (f *pqCloud) encryptedResponse(w http.ResponseWriter, path, pin string, request, payload []byte) ([]byte, []byte) {
	t := f.t
	k := f.keys[pin]
	if k == nil {
		t.Fatal("unverified pin")
	}
	fields, _ := decodeObject(request)
	blob, _ := hex.DecodeString(fields["encrypted_request"].(string))
	pinBytes, _ := hex.DecodeString(pin)
	stream := fields["stream"] == true
	model := fields["model"].(string)
	aad := bytes.Join([][]byte{append([]byte(e2eeV4RequestDomain), pinBytes...), []byte(path), []byte(model), {pqFlag(stream)}}, []byte{0})
	recipient, err := hpke.NewRecipient(blob[:1120], k, hpke.HKDFSHA256(), hpke.AES256GCM(), aad)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := recipient.Open(aad, blob[1120:])
	if err != nil {
		t.Fatal(err)
	}
	_, nonce, _, err := decodeV4RequestFrame(frame)
	if err != nil {
		t.Fatal(err)
	}
	salt := bytes.Repeat([]byte{7}, 16)
	suffix := string([]byte{0, pinBytes[0]}) + string(nonce[:]) + string(salt)
	key, _ := recipient.Export("nearai-e2ee-response-key-v4"+suffix, 32)
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	seal := func(name string, kind byte, seq uint64, inner []byte) []byte {
		iv, _ := recipient.Export("nearai-e2ee-response-nonce-v4"+suffix, 12)
		binary.BigEndian.PutUint64(iv[4:], binary.BigEndian.Uint64(iv[4:])^seq)
		aad := bytes.Join([][]byte{append([]byte(e2eeV4ResponseDomain), pinBytes...), nonce[:], salt, []byte(path), {pqFlag(stream)}, {kind}, binary.BigEndian.AppendUint64(nil, seq)}, []byte{0})
		frame, _ := encodeV4ResponseFrame(inner)
		wire := gcm.Seal(nil, iv, frame, append(aad, pqFlag(kind != 2)))
		return fixtureJSON(t, map[string]string{name: hex.EncodeToString(append(salt, wire...))})
	}
	var response []byte
	if stream {
		w.Header().Set("Content-Type", "text/event-stream")
		response = fmt.Appendf(nil, ": comment\r\n\r\ndata: %s\r\n\r\ndata: %s\n\ndata: %s\n\ndata: [DONE]",
			seal("encrypted_event", 2, 0, []byte(`{"id":"","choices":[]}`)), seal("encrypted_event", 2, 1, payload), seal("encrypted_end", 3, 2, []byte(`{"chunk_count":2}`)))
	} else {
		response = seal("encrypted_response", 1, 0, payload)
	}
	text, _ := pqJSON([]any{"nearai-e2ee-receipt-v1", string(f.algo), pqDigest(f.model.PublicKey().Bytes()), pin[2:], hex.EncodeToString(nonce[:]), path, model, stream, "success", pqDigest(request), pqDigest(response)})
	return response, text
}

func TestPQReplicaSelection(t *testing.T) {
	raw, err := os.ReadFile("../test-fixtures/pq-replicas.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Replicas  [2]string
		Code      string
		Retryable bool
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(strings.Join(tc.Replicas[:], "_"), func(t *testing.T) {
			f := newPQCloud(t, MLDSA65)
			f.replicas = tc.Replicas
			o := f.options(true)
			o.ModelVerification.CPU.Intel = func(ctx context.Context, quote string) (QuoteVerificationResult, error) {
				if quote == "unavailable" {
					return QuoteVerificationResult{}, &Error{Code: "quote.collateral_unavailable", Retryable: true}
				}
				return fakeQuote(ctx, quote)
			}
			client, err := NewInferenceClient(o)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			result, err := client.VerifyDeployment(t.Context(), "canonical/model")
			if tc.Code != "" {
				if requireCode(t, err, tc.Code).Retryable != tc.Retryable {
					t.Fatalf("expected retryable=%v", tc.Retryable)
				}
			} else if err != nil || len(result.Models) != 1 {
				t.Fatalf("expected one verified replica, got %v", err)
			}
		})
	}
}

func TestPQClientAndStandaloneReceipts(t *testing.T) {
	for _, algo := range []SigningAlgo{MLDSA65, MLDSA87} {
		for _, encrypted := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/encrypted=%v", algo, encrypted), func(t *testing.T) {
				f := newPQCloud(t, algo)
				o := f.options(encrypted)
				o.MaxRetries = 5
				c, err := NewInferenceClient(o)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				deployment, err := c.VerifyDeployment(t.Context(), "canonical/model")
				if err != nil || (deployment.ModelKey != nil) != encrypted || len(deployment.Models) != int(pqFlag(encrypted)) {
					t.Fatalf("deployment: %v", err)
				}
				f.pending = 1
				if encrypted {
					f.pending = 2
				}
				result, err := c.Chat.Completions.New(t.Context(), typedChatRequest())
				if err != nil {
					t.Fatal(err)
				}
				if !encrypted {
					_, err = c.VerifyResponse(t.Context(), result.ID)
					requireCode(t, err, "api.completion_signature_unavailable")
					if f.lookups != 1 {
						t.Fatalf("plaintext lookup attempts: %d", f.lookups)
					}
				}
				receipt, err := c.VerifyResponse(t.Context(), result.ID)
				if err != nil || (receipt.SignatureKind == "provider_tee") != encrypted {
					t.Fatalf("receipt: %v", err)
				}
				if f.lookups != f.pending+1 || f.posts != 1 || f.models != int(pqFlag(encrypted)) || f.gateways != 1+int(pqFlag(encrypted)) {
					t.Fatalf("unexpected calls %d %d %d %d", f.lookups, f.posts, f.models, f.gateways)
				}
				capture := NewResponseReceipt()
				options := ChatCompletionOptions{ClientOptions: o.ClientOptions, Receipt: capture, SigningAlgo: algo}
				if encrypted {
					options.SigningAlgo = ""
					options.E2EE, options.ModelKey = true, deployment.ModelKey
					consumeProviderStream(t, NewChatCompletionStreaming(t.Context(), typedChatRequest(), options))
				} else if _, err := NewChatCompletion(t.Context(), typedChatRequest(), options); err != nil {
					t.Fatal(err)
				}
				verify := VerifyResponseOptions{ClientOptions: o.ClientOptions, Gateway: deployment.Gateway, Models: deployment.Models}
				verify.Signature = fetchStandaloneSignature(t, capture, verify)
				checkStandaloneReceipt(t, capture, verify, "body-id")
				if encrypted {
					verify.Models[0].Report.EncryptionPublicKey = "00"
					_, err := VerifyResponse(t.Context(), capture, verify)
					requireCode(t, err, "signature.signer_mismatch")
				}
				if f.posts != 2 || f.lookups != f.pending+2 {
					t.Fatal("offline verification reached the network")
				}
			})
		}
	}
}

func TestPQRawHTTPReceipts(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		f := newPQCloud(t, MLDSA65)
		c, err := NewInferenceClient(f.options(encrypted))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		for _, path := range []string{"completions", "responses", "messages", "embeddings", "images/generations"} {
			streamRoute := path == "completions" || path == "responses" || path == "messages"
			body := `{"model":"canonical/model"}`
			if !encrypted && !streamRoute {
				body = `{"model":"canonical/model","stream":null}`
			}
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, c.BaseURL()+path, strings.NewReader(body))
			res, err := c.RoundTrip(req)
			if encrypted && streamRoute {
				requireCode(t, err, "api.invalid_input")
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			id := "body-id"
			if !encrypted && !streamRoute {
				id = "header-id"
			}
			if _, err = c.VerifyResponse(t.Context(), id); err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			c.ClearResponseCache()
		}
	}
}

func TestPQRotationRechecksGolden(t *testing.T) {
	f := newPQCloud(t, MLDSA65)
	o := f.options(true)
	o.MaxRetries = 1
	var pins []string
	o.GoldenMeasurements = GoldenMeasurementsVerifierFunc(func(_ context.Context, _ VerifiedAttestation, models []VerifiedAttestation) (*GoldenMeasurementsResult, error) {
		if len(models) != 1 {
			t.Fatalf("got %d reports", len(models))
		}
		pins = append(pins, models[0].ModelKeyID)
		if len(pins) > 1 {
			return nil, goldenError("unsupported_snp_manager")
		}
		return &GoldenMeasurementsResult{}, nil
	})
	c, err := NewInferenceClient(o)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	f.rejectStatus, f.rejectCode = 409, "stale_model_key"
	_, err = c.Chat.Completions.New(t.Context(), typedChatRequest())
	requireInferenceHTTPStatus(t, err, 409)
	_, err = c.Chat.Completions.New(t.Context(), typedChatRequest())
	requireGoldenReason(t, err, "unsupported_snp_manager")
	if len(pins) != 2 || pins[0] == pins[1] || f.posts != 1 || f.models != 1 || f.gateways != 2 {
		t.Fatal("rotation bypassed policy, replayed or fetched new candidates")
	}
}

func TestPQReceiptRetryBudget(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		block  bool
		want   int
		code   string
	}{
		{"unavailable", 200, false, 3, "api.completion_signature_unavailable"},
		{"partial", 200, false, 1, "api.invalid_response"},
		{"pending", 404, false, 3, "api.completion_signature_unavailable"},
		{"no-retry", 200, true, 1, "api.completion_signature_unavailable"},
		{"rate-limit", 429, true, 1, "api.http_status"},
		{"conflict", 409, false, 1, "api.http_status"},
		{"too-early", 425, false, 1, "api.http_status"},
		{"pin-mismatch", 0, false, 1, "binding.spki_fingerprint_mismatch"},
		{"oversize", 200, false, 1, "api.body_too_large"},
		{"long-retry", 429, false, 1, "api.completion_signature_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			api, err := newCloudAPI(ClientOptions{HTTPClient: &http.Client{Transport: cloudTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if tc.status == 0 {
					return nil, failure("binding.spki_fingerprint_mismatch", nil)
				}
				w := httptest.NewRecorder()
				if tc.block {
					w.Header().Set("X-Should-Retry", "false")
				}
				w.Header().Set("Retry-After", "0")
				if tc.name == "long-retry" {
					w.Header().Set("Retry-After", "121")
				}
				w.WriteHeader(tc.status)
				if tc.name == "oversize" {
					w.Write(make([]byte, (8<<20)+1))
				} else if tc.name == "partial" {
					io.WriteString(w, `{"status":"unavailable","signature":null}`)
				} else {
					io.WriteString(w, `{"status":"unavailable"}`)
				}
				return w.Result(), nil
			})}})
			if err != nil {
				t.Fatal(err)
			}
			api.maxRetries = 8
			capture := responseCapture{original: ModelResponseContext{EndpointPath: "/v1/chat/completions"}}
			_, err = capture.fetchSignature(t.Context(), api, "r.1", MLDSA65)
			failure := requireCode(t, err, tc.code)
			wantRetryable := !tc.block
			if tc.code == "api.http_status" && failure.Retryable != wantRetryable {
				t.Fatalf("unexpected manual retry status for %d: %v", tc.status, failure.Retryable)
			}
			if calls != tc.want {
				t.Fatalf("got %d attempts, want %d", calls, tc.want)
			}
		})
	}
}

func TestPQUnsupportedModesFailBeforeIO(t *testing.T) {
	f := newPQCloud(t, MLDSA65)
	for _, tc := range []struct {
		mutate func(*InferenceOptions)
		code   string
	}{
		{func(o *InferenceOptions) { o.OHTTP = true }, "api.invalid_input"},
		{func(o *InferenceOptions) { o.E2EEVersion = E2EEVersion3 }, "api.invalid_input"},
		{func(o *InferenceOptions) { o.ModelVerification.Policy.RequireGPUEvidence = true }, "policy.model_attestation_required"},
		{func(o *InferenceOptions) { o.GoldenMeasurements = goldenCatalog(t) }, "policy.model_attestation_required"},
	} {
		opts := f.options(false)
		tc.mutate(&opts)
		_, err := NewInferenceClient(opts)
		requireCode(t, err, tc.code)
	}
	for _, encrypted := range []bool{false, true} {
		c, err := NewInferenceClient(f.options(encrypted))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		reject := func(path, body string) {
			t.Helper()
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, c.BaseURL()+path, strings.NewReader(body))
			_, err := c.RoundTrip(req)
			requireCode(t, err, "api.invalid_input")
		}
		reject("chat/completions?q=1", `{"model":"canonical/model"}`)
		reject("images/generations", `{"model":"canonical/model","stream":true}`)
		if encrypted {
			reject("images/generations", `{"model":"canonical/model","stream":false}`)
			for _, path := range []string{"completions", "responses", "messages"} {
				reject(path, `{"model":"canonical/model"}`)
			}
		}
	}
	_, err := SystemOne(t.Context(), systemOneRequest(), SystemOneOptions{SigningAlgo: MLDSA65, ClientOptions: f.options(false).ClientOptions})
	requireCode(t, err, "api.invalid_input")
	if f.gateways+f.models+f.posts != 0 {
		t.Fatal("unsupported request reached the network")
	}
}

func TestPQRejectionBodyLimitDoesNotReplay(t *testing.T) {
	for status, code := range map[int]string{
		409: "stale_model_key",
		429: "ephemeral_replica_unavailable",
		503: "ephemeral_replica_unavailable",
	} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			f := newPQCloud(t, MLDSA65)
			f.rejectStatus, f.rejectCode = status, code
			options := f.options(true)
			options.MaxRetries = 1
			c, err := NewInferenceClient(options)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			f.rejectSize = 64 << 10
			_, err = c.Chat.Completions.New(t.Context(), typedChatRequest())
			requireInferenceHTTPStatus(t, err, status)
			if f.posts != 1 {
				t.Fatalf("replayed rejection at limit: %d requests", f.posts)
			}
			f.rejectSize++
			_, err = c.Chat.Completions.New(t.Context(), typedChatRequest())
			if f.posts != 2 {
				t.Fatalf("replayed oversized rejection: %d requests", f.posts)
			}
			requireCode(t, err, "api.body_too_large")
		})
	}
}

func TestPQRetirementKeepsOriginalReceipt(t *testing.T) {
	f := newPQCloud(t, MLDSA65)
	c, err := NewInferenceClient(f.options(true))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	result, err := c.Chat.Completions.New(t.Context(), typedChatRequest())
	if err != nil {
		t.Fatal(err)
	}
	first := c.sessions["canonical/model"]
	for _, rejection := range []struct {
		status int
		code   string
		rotate bool
	}{
		{503, "stale_model_key", false},
		{409, "ephemeral_replica_unavailable", false},
		{429, "rate_limit_exceeded", false},
		{503, "ephemeral_replica_unavailable", true},
	} {
		f.rejectStatus, f.rejectCode = rejection.status, rejection.code
		_, err = c.Chat.Completions.New(t.Context(), typedChatRequest())
		requireInferenceHTTPStatus(t, err, rejection.status)
		next := c.sessions["canonical/model"]
		if (first.selected == next.selected) == rejection.rotate || !first.expires.Equal(next.expires) {
			t.Fatalf("incorrect rotation for %d %s", rejection.status, rejection.code)
		}
	}
	receipt, err := c.VerifyResponse(t.Context(), result.ID)
	if err != nil || len(receipt.Attestations) != 1 || receipt.Attestations[0].ModelKeyID != first.selected.ModelKeyID || f.models != 1 {
		t.Fatalf("receipt lost the original key: %v", err)
	}
}

func TestPQBatchReceiptIDs(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		for _, endpoint := range []string{"embeddings", "images/generations"} {
			f := newPQCloud(t, MLDSA65)
			c, err := NewInferenceClient(f.options(encrypted))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			var id string
			if endpoint == "embeddings" {
				result, err := c.Embeddings.New(t.Context(), embeddingParams())
				if err != nil {
					t.Fatal(err)
				}
				id = result.ID
			} else {
				result, err := c.Images.Generate(t.Context(), ImageGenerateParams{Model: "canonical/model", Prompt: "a sailboat"})
				if err != nil {
					t.Fatal(err)
				}
				id = result.ID
			}
			want := "header-id"
			if encrypted {
				want = "body-id"
			}
			if id != want {
				t.Fatalf("%s encrypted=%v: ID %q, want %q", endpoint, encrypted, id, want)
			}
			if _, err = c.VerifyResponse(t.Context(), id); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestSignaturePinMismatchOnlyInvalidatesBoundSession(t *testing.T) {
	for _, refresh := range []bool{false, true} {
		t.Run(fmt.Sprintf("refresh=%t", refresh), func(t *testing.T) {
			f := newPQCloud(t, MLDSA65)
			options := f.options(false)
			options.HTTPClient.Transport = cloudTestTransport(func(req *http.Request) (*http.Response, error) {
				if strings.Contains(req.URL.Path, "/signature/") {
					return nil, failure("binding.spki_fingerprint_mismatch", nil)
				}
				return f.RoundTrip(req)
			})
			c, err := NewInferenceClient(options)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			result, err := c.Chat.Completions.New(t.Context(), typedChatRequest())
			if err != nil {
				t.Fatal(err)
			}
			if refresh {
				if _, err := c.VerifyDeployment(t.Context(), "canonical/model", VerifyOptions{ForceRefresh: true}); err != nil {
					t.Fatal(err)
				}
			}
			_, err = c.VerifyResponse(t.Context(), result.ID)
			requireCode(t, err, "binding.spki_fingerprint_mismatch")
			if _, err := c.VerifyDeployment(t.Context(), "canonical/model"); err != nil {
				t.Fatal(err)
			}
			if f.gateways != 2 || f.posts != 1 {
				t.Fatalf("gateway checks=%d inference requests=%d", f.gateways, f.posts)
			}
		})
	}
}

func TestPQPinMismatchInvalidatesSession(t *testing.T) {
	f := newPQCloud(t, MLDSA65)
	c, err := NewInferenceClient(f.options(false))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.VerifyDeployment(t.Context(), "canonical/model"); err != nil {
		t.Fatal(err)
	}
	// Simulate a pin failure before dispatch on the cached transport.
	s := c.sessions["canonical/model"]
	s.transport = cloudTestTransport(func(*http.Request) (*http.Response, error) {
		return nil, failure("binding.spki_fingerprint_mismatch", nil)
	})
	_, err = c.Chat.Completions.New(t.Context(), typedChatRequest())
	requireCode(t, err, "binding.spki_fingerprint_mismatch")
	if f.posts != 0 || f.gateways != 1 {
		t.Fatal("replayed a request after pin mismatch")
	}
	if _, err = c.Chat.Completions.New(t.Context(), typedChatRequest()); err != nil {
		t.Fatal(err)
	}
	if f.posts != 1 || f.gateways != 2 {
		t.Fatal("expected a fresh gateway session")
	}
}
