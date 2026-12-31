package nearai

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPinnedGatewaySessionLifetime(t *testing.T) {
	c, err := NewInferenceClient(InferenceOptions{E2EE: true, SigningAlgo: MLDSA65})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	var calls atomic.Int32
	load := func(context.Context) (*session, error) {
		calls.Add(1)
		return &session{}, nil
	}
	first, err := c.loadSession(t.Context(), gatewaySessionKey, false, load)
	if err != nil {
		t.Fatal(err)
	}

	for _, model := range []string{"first", "second"} {
		got, client, key, err := c.modelTransport(t.Context(), model, false)
		if err != nil || got != first {
			t.Fatalf("expected shared Gateway session, got %v", err)
		}
		c.releasePQClient(key, client)
	}

	fresh, err := c.loadSession(t.Context(), gatewaySessionKey, true, load)
	if err != nil || fresh == first {
		t.Fatal("explicit refresh reused old evidence")
	}
	fresh.expires = time.Now().Add(-time.Second)

	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			next, err := c.loadSession(t.Context(), gatewaySessionKey, false, load)
			if err != nil || next == fresh {
				t.Error("expected new Gateway evidence")
			}
		})
	}
	group.Wait()
	if got := calls.Load(); got != 3 {
		t.Fatalf("expected three Gateway verifications, got %d", got)
	}
}

func TestPQClientCacheLifetime(t *testing.T) {
	c := &inferenceClient{
		pqClients:      make(map[pqClientKey]*pqClient),
		pqPending:      make(map[pqClientKey]*pqClient),
		attestationTTL: time.Hour,
	}
	now := time.Now()
	insert := func(i int) *pqClient {
		client := &pqClient{}
		client.evidence.Store(&pqEvidence{started: now.Add(time.Duration(i-maxPQClients) * time.Second)})
		key := pqClientKey{"ml-dsa-65", strconv.Itoa(i)}
		c.pqPending[key] = client
		c.cachePQClient(key, client)
		return client
	}
	first := insert(0)
	for i := 1; i <= maxPQClients; i++ {
		insert(i)
	}

	if len(c.pqClients) != maxPQClients || c.pqClients[pqClientKey{"ml-dsa-65", "0"}] != nil {
		t.Fatal("expected the oldest verified client to be evicted")
	}
	if first.evidence.Load() == nil {
		t.Fatal("eviction modified an in-flight client")
	}

	c.cachePQClient(pqClientKey{"ml-dsa-87", "other"}, &pqClient{})
	if len(c.pqClients) != maxPQClients || c.pqClients[pqClientKey{"ml-dsa-65", "1"}] == nil {
		t.Fatal("a failed attestation displaced a verified client")
	}

	c.prune(now.Add(time.Hour))
	if len(c.pqClients) != 0 {
		t.Fatal("expired evidence retained")
	}
	c.attestationTTL = 0
	insert(1)
	if len(c.pqClients) != 0 {
		t.Fatal("zero TTL must disable reuse")
	}
}

func TestPQModelBinding(t *testing.T) {
	raw, err := os.ReadFile("../test-fixtures/pq-v4.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Algorithm, Model, Pin string
		SigningSize           int    `json:"signing_size"`
		ReportData            string `json:"report_data"`
		TLS                   bool
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		report, err := hex.DecodeString(c.ReportData)
		if err != nil {
			t.Fatal(err)
		}
		enc := bytes.Repeat([]byte{0x11}, 1216)
		sig := bytes.Repeat([]byte{0x22}, c.SigningSize)
		nonce := bytes.Repeat([]byte{0x33}, 32)
		var tls []byte
		if c.TLS {
			tls = bytes.Repeat([]byte{0x44}, 32)
		}

		verify := func() (string, error) {
			return verifyPQModelBinding(c.Algorithm, c.Model, enc, sig, nonce, tls, report)
		}
		if pin, err := verify(); err != nil || pin != c.Pin {
			t.Fatalf("pin %s: %v", pin, err)
		}
		if !c.TLS {
			a, claims := customSNPFixture(t)
			a.KeyMode, a.ModelName, a.Nonce = "ephemeral", c.Model, hex.EncodeToString(nonce)
			a.Signer = SigningIdentity{SigningAlgo(c.Algorithm), pqDigest(sig)}
			a.SigningPublicKey = hex.EncodeToString(sig)
			a.EncryptionPublicKey = hex.EncodeToString(enc)
			// Match the synthetic envelope to the authenticated report data.
			a.DstackAttestation = strings.Replace(a.DstackAttestation, hex.EncodeToString(claims.ReportData), c.ReportData, 1)
			claims.ReportData = report
			var opts VerificationOptions
			opts.CPU.AMD = func(context.Context, SNPReportEvidence) (SNPReportVerificationResult, error) { return claims, nil }
			binding := ClientBinding{Nonce: a.Nonce, ModelName: c.Model, KeyMode: a.KeyMode, SigningAlgo: a.Signer.SigningAlgo}

			verified, err := VerifyModelAttestation(t.Context(), a, binding, opts)
			if err != nil || verified.ModelKeyID != c.Pin {
				t.Fatalf("custom AMD verification: %v", err)
			}

			a.EncryptionPublicKey = hex.EncodeToString(make([]byte, 1216))
			_, err = VerifyModelAttestation(t.Context(), a, binding, opts)
			requireCode(t, err, "binding.model_public_key_mismatch")
		}

		for _, field := range [][]byte{enc, sig, nonce, report} {
			field[0] ^= 1
			if _, err := verify(); err == nil {
				t.Fatal("accepted modified binding")
			}
			field[0] ^= 1
		}
		sig = sig[1:]
		if _, err := verify(); err == nil {
			t.Fatal("accepted truncated signing key")
		}
	}
}

func TestPQClientStopsAtUnboundQuote(t *testing.T) {
	signing := make([]byte, 2592)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/attestation/report" {
			t.Error("unexpected inference request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"model_attestations": []map[string]string{{
			"model_name":            r.URL.Query().Get("model"),
			"request_nonce":         r.URL.Query().Get("nonce"),
			"signing_algo":          "ml-dsa-87",
			"key_mode":              "ephemeral",
			"signing_address":       pqDigest(signing),
			"signing_public_key":    hex.EncodeToString(signing),
			"encryption_public_key": hex.EncodeToString(make([]byte, 1216)),
		}}})
	}))
	defer server.Close()
	verified := false
	client := pqClient{
		HTTP:      server.Client(),
		BaseURL:   server.URL + "/v1/",
		Algorithm: "ml-dsa-87",
		VerifyQuote: func(context.Context, json.RawMessage) ([]byte, error) {
			verified = true
			return make([]byte, 64), nil
		},
	}

	raw, _ := json.Marshal(map[string]string{"model": t.Name()})
	result, err := client.exchange(t.Context(), "/v1/embeddings", raw, client.HTTP, nil)

	if !verified || err == nil || result != nil {
		t.Fatal("expected report data rejection before inference")
	}
}

func TestPQStreamControlRecords(t *testing.T) {
	raw, err := os.ReadFile("../test-fixtures/pq-sse.json")
	if err != nil {
		t.Fatal(err)
	}
	var records map[string]string
	if err := json.Unmarshal(raw, &records); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"errorDone", "errorOnly"} {
		if _, err := pqStreamData([]byte(records[name])); err == nil {
			t.Fatalf("accepted %s as normal completion", name)
		}
	}
	if data, err := pqStreamData([]byte(records["keepalive"])); err != nil || data != "" {
		t.Fatal("expected a comment without data")
	}
	if data, err := pqStreamData([]byte(records["done"])); err != nil || data != "[DONE]" {
		t.Fatal("missing terminal marker")
	}
}

func TestPQDelayedStreamID(t *testing.T) {
	for _, first := range []string{`{}`, `{"id":""}`, `{"id":"  "}`} {
		var x pqExchange
		if err := x.checkStreamID([]byte(first), nil, 2); err != nil || x.streamID != "" {
			t.Fatal("an empty ID must leave the stream unbound")
		}

		outer := map[string]any{"id": "a"}
		if err := x.checkStreamID([]byte(`{"id":"a"}`), outer, 2); err != nil || x.streamID != "a" {
			t.Fatal("expected the first usable stream ID")
		}
		if err := x.checkStreamID(nil, outer, 3); err != nil {
			t.Fatal(err)
		}
		if x.checkStreamID([]byte(`{"id":"b"}`), nil, 2) == nil || x.checkStreamID(nil, map[string]any{"id": "b"}, 3) == nil {
			t.Fatal("accepted a conflicting stream ID")
		}
	}
}

func TestPQGatewayReceipt(t *testing.T) {
	data, err := os.ReadFile("../test-fixtures/pq-gateway.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Algorithm       string
		Report, Receipt json.RawMessage
		TLS             string
		Data            string `json:"report_data"`
	}
	if err = json.Unmarshal(data, &cases); err != nil || len(cases) != 2 {
		t.Fatal("invalid fixtures")
	}
	for _, c := range cases {
		var report struct {
			Public  string `json:"signing_public_key"`
			Address string `json:"signing_address"`
			Nonce   string `json:"request_nonce"`
		}
		var receipt struct{ Text, Signature string }
		if json.Unmarshal(c.Report, &report) != nil || json.Unmarshal(c.Receipt, &receipt) != nil {
			t.Fatal("invalid fixture")
		}
		a, q, _ := attestationFixture(t, Ed25519)
		signer := SigningIdentity{SigningAlgo(c.Algorithm), report.Address}
		a.Signer, a.SigningPublicKey = signer, report.Public
		a.Nonce, a.SPKIFingerprint, a.ReportedQuoteData = report.Nonce, c.TLS, c.Data
		q.ReportData, err = hex.DecodeString(c.Data)
		if err != nil {
			t.Fatal(err)
		}

		binding := ClientBinding{Nonce: report.Nonce, SPKIFingerprint: c.TLS}
		opts := VerificationOptions{CPU: CPUVerifiers{Intel: fixedQuote(q)}}
		verified, err := VerifyGatewayAttestation(t.Context(), a, binding, opts)
		if err != nil {
			t.Fatal(err)
		}

		a.SigningPublicKey = "00"
		if _, err = VerifyGatewayAttestation(t.Context(), a, binding, opts); err == nil {
			t.Fatal("accepted wrong binding")
		}

		sig := CompletionSignature{"gateway", receipt.Text, receipt.Signature, signer}
		req, res := []byte{1}, []byte{2}
		if err := VerifyGatewayResponse(req, res, sig, verified, "id"); err != nil {
			t.Fatal(err)
		}
		if VerifyGatewayResponse(req, res, sig, verified) == nil ||
			VerifyGatewayResponse(req, res, sig, verified, "other") == nil ||
			VerifyGatewayResponse(res, req, sig, verified, "id") == nil {
			t.Fatal("accepted a mismatched gateway receipt")
		}
		sig.Kind = "provider_tee"
		if VerifyGatewayResponse(req, res, sig, verified, "id") == nil {
			t.Fatal("accepted model signature")
		}
	}
}

func TestPQReceiptStopsOnPinMismatch(t *testing.T) {
	var calls int
	transport := gpuTestTransport(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, failure("binding.spki_fingerprint_mismatch", nil)
	})
	client := pqClient{
		HTTP:      &http.Client{Transport: transport},
		BaseURL:   "https://example.test/v1/",
		Algorithm: "ml-dsa-65",
	}

	_, err := client.lookupReceipt(t.Context(), &pqRecord{ID: "r"}, VerifiedAttestation{})

	var sdk *Error
	if !errors.As(err, &sdk) || sdk.Code != "binding.spki_fingerprint_mismatch" || calls != 1 {
		t.Fatalf("receipt pin failure after %d calls: %v", calls, err)
	}
}

func TestPQReceiptStopsOnExplicitHint(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusTooManyRequests} {
		var calls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("X-Should-Retry", "false")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "unavailable"})
		}))
		client := pqClient{
			HTTP:      server.Client(),
			BaseURL:   server.URL + "/v1/",
			Algorithm: "ml-dsa-65",
		}

		_, err := client.lookupReceipt(t.Context(), &pqRecord{ID: "r"}, VerifiedAttestation{})
		server.Close()

		if calls.Load() != 1 {
			t.Fatalf("status %d: got %d requests, want one", status, calls.Load())
		}
		if status == http.StatusOK {
			requireCode(t, err, "api.completion_signature_unavailable")
			continue
		}
		var apiErr *Error
		if !errors.As(err, &apiErr) || apiErr.Code != "api.http_status" || apiErr.Details["status"] != status || apiErr.Retryable {
			t.Fatalf("unexpected receipt result: %v", err)
		}
	}
}

func TestPQReceiptUnavailable(t *testing.T) {
	for _, tc := range []struct {
		input    string
		expected bool
	}{
		{`{"error_code":"unavailable","message":"pending"}`, true},
		{`{"error_code":"unavailable","message":"pending","text":"invalid"}`, false},
		{`{"status":"unavailable","signature":"invalid"}`, false},
	} {
		if unavailableReceipt([]byte(tc.input)) != tc.expected {
			t.Fatal(tc.input)
		}
	}
}

func TestPQInterop(t *testing.T) {
	data, err := os.ReadFile("../test-fixtures/pq-interop.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Algorithm                           string
		PublicKey                           string `json:"signing_key"`
		RequestFrame                        string `json:"request_frame"`
		Model, Path, Pin, Request, Response string
		Receipt                             json.RawMessage
	}
	if err = json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	for _, v := range cases {
		var receipt struct {
			Address         string `json:"signing_address"`
			Text, Signature string
		}
		if err = json.Unmarshal(v.Receipt, &receipt); err != nil {
			t.Fatal(err)
		}
		record := pqRecord{ID: "r.1", Algorithm: v.Algorithm, Address: receipt.Address, Text: receipt.Text, PublicKey: v.PublicKey}
		if err = record.Verify(v.Receipt); err != nil {
			t.Fatal(err)
		}

		signer := SigningIdentity{SigningAlgo(v.Algorithm), receipt.Address}
		attestation := VerifiedAttestation{Signer: signer, ModelName: v.Model, ModelKeyID: v.Pin, SigningPublicKey: v.PublicKey}
		t.Run(v.Algorithm+"/interrupted-receipt", func(t *testing.T) {
			testInterruptedReceipt(t, record, attestation, v.Receipt)
		})

		sig := CompletionSignature{"provider_tee", receipt.Text, receipt.Signature, signer}
		frame, err := hex.DecodeString(v.RequestFrame)
		if err != nil {
			t.Fatal(err)
		}
		original := ModelResponseContext{v.Path, frame[9:25]}
		verify := func(opts ...ModelResponseContext) error {
			return VerifyModelResponse([]byte(v.Request), []byte(v.Response), sig, attestation, opts...)
		}
		if err := verify(original); err != nil {
			t.Fatal(err)
		}
		if verify() == nil || verify(ModelResponseContext{v.Path, make([]byte, 16)}) == nil || verify(ModelResponseContext{"/v1/embeddings", original.RequestNonce}) == nil {
			t.Fatal("accepted incorrect receipt context")
		}

		var fields []any
		if err = json.Unmarshal([]byte(receipt.Text), &fields); err != nil {
			t.Fatal(err)
		}
		encoded, err := pqJSON(fields)
		if err != nil || string(encoded) != receipt.Text {
			t.Fatal("noncanonical UTF-8 transcript")
		}
		record.Text += " "
		if record.Verify(v.Receipt) == nil {
			t.Fatal("accepted modified receipt")
		}
	}
}

func testInterruptedReceipt(t *testing.T, record pqRecord, evidence VerifiedAttestation, receipt json.RawMessage) {
	t.Helper()
	var valid map[string]any
	if err := json.Unmarshal(receipt, &valid); err != nil {
		t.Fatal(err)
	}
	valid["signature_kind"] = "provider_tee"

	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("X-Should-Retry", "false")
			w.Header().Set("Content-Length", "10")
			_, _ = io.WriteString(w, "{")
			return
		}
		_ = json.NewEncoder(w).Encode(valid)
	}))
	defer server.Close()

	transport := pqClient{
		HTTP: server.Client(), BaseURL: server.URL + "/v1/", Algorithm: record.Algorithm,
	}
	client := inferenceClient{
		ctx: t.Context(),
		responses: map[string]*responseRecord{
			record.ID: {
				expires: time.Now().Add(time.Hour),
				verifyReceipt: func(ctx context.Context) (VerifiedCompletionResult, error) {
					return transport.lookupReceipt(ctx, &record, evidence)
				},
			},
		},
	}

	_, err := client.VerifyResponse(t.Context(), record.ID)
	requireCode(t, err, "api.completion_signature_unavailable")
	if calls.Load() != 1 {
		t.Fatal("unexpected automatic retry")
	}

	result, err := client.VerifyResponse(t.Context(), record.ID)
	if err != nil || result.ID != record.ID || calls.Load() != 2 {
		t.Fatalf("explicit retry failed after %d calls: %v", calls.Load(), err)
	}
}

type pqKeyCase struct {
	Model, Pin, Path, Salt string
	Stream                 bool
	Frames                 []struct{ Frame string }
	Algorithm              string
	PublicKey              string `json:"public_key"`
	SigningKey             string `json:"signing_key"`
}

func pqKeyCases(t *testing.T) []pqKeyCase {
	t.Helper()
	raw, err := os.ReadFile("../test-fixtures/pq-interop.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []pqKeyCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	return cases
}

func TestPQSNPModelPolicy(t *testing.T) {
	proof, err := os.ReadFile("../test-fixtures/turin-with-chain.scale")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range pqKeyCases(t) {
		t.Run(tc.Algorithm, func(t *testing.T) {
			verifier := func(context.Context, string) (QuoteVerificationResult, error) {
				t.Fatal("unexpected Intel verification")
				return QuoteVerificationResult{}, nil
			}
			c := pqClient{Algorithm: tc.Algorithm}
			c.options.ModelVerification = VerificationOptions{
				Policy: AttestationPolicy{AcceptedTCBStatuses: []string{}},
				CPU:    CPUVerifiers{Intel: verifier},
			}
			signing, err := hex.DecodeString(tc.SigningKey)
			if err != nil {
				t.Fatal(err)
			}
			nonce := make([]byte, 32)
			x := pqExchange{model: "m"}
			report := map[string]any{
				"model_name":            x.model,
				"key_mode":              "ephemeral",
				"signing_algo":          tc.Algorithm,
				"signing_address":       pqDigest(signing),
				"signing_public_key":    tc.SigningKey,
				"encryption_public_key": tc.PublicKey,
				"request_nonce":         hex.EncodeToString(nonce),
				"intel_quote":           "",
				"event_log":             []string{},
				"info":                  map[string]any{"tcb_info": map[string]string{"app_compose": "{}"}},
				"dstack_attestation":    hex.EncodeToString(proof),
			}
			check := func(code string) {
				t.Helper()
				raw, err := json.Marshal(report)
				if err != nil {
					t.Fatal(err)
				}
				_, err = c.authenticate(t.Context(), raw, &x, nonce)
				requireCode(t, err, code)
			}

			// Stop before collateral lookup, then reject truncated evidence even with a quote.
			check("policy.tcb_status_not_allowed")
			report["dstack_attestation"] = hex.EncodeToString(proof[:4])
			report["intel_quote"] = "aa"
			check("quote.verification_failed")
		})
	}
}

func TestPQCandidateCollateralErrors(t *testing.T) {
	tc := pqKeyCases(t)[0]
	signing, err := hex.DecodeString(tc.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 32)
	report := map[string]string{
		"model_name":            tc.Model,
		"key_mode":              "ephemeral",
		"request_nonce":         hex.EncodeToString(nonce),
		"signing_algo":          tc.Algorithm,
		"signing_address":       pqDigest(signing),
		"signing_public_key":    tc.SigningKey,
		"encryption_public_key": tc.PublicKey,
	}
	body, err := json.Marshal(map[string]any{"model_attestations": []any{report, report}})
	if err != nil {
		t.Fatal(err)
	}

	unavailable := &Error{Code: "quote.collateral_unavailable", Retryable: true}
	rejected := failure("binding.model_public_key_mismatch", nil)
	for _, failures := range [][]error{
		{unavailable, unavailable},
		{rejected, unavailable},
		{unavailable, rejected},
	} {
		i := 0
		client := pqClient{
			Algorithm: tc.Algorithm,
			VerifyQuote: func(context.Context, json.RawMessage) ([]byte, error) {
				err := failures[i]
				i++
				return nil, err
			},
		}
		entry := &pqEvidence{nonce: nonce, body: body}

		_, _, err := client.selectCandidate(t.Context(), &pqExchange{model: tc.Model}, entry, nil, 0)

		if i != len(failures) {
			t.Fatal("expected verification of both candidates")
		}
		if !slices.Contains(failures, rejected) {
			if err != unavailable {
				t.Fatalf("expected original collateral error, got %v", err)
			}
		} else {
			requireCode(t, err, "binding.model_public_key_mismatch")
			if !errors.Is(err, rejected) {
				t.Fatal("lost binding failure")
			}
		}
	}
}

func pqTestVerifier(tc pqKeyCase) func(context.Context, json.RawMessage, []byte) ([]byte, error) {
	enc, _ := hex.DecodeString(tc.PublicKey)
	return func(_ context.Context, report json.RawMessage, nonce []byte) ([]byte, error) {
		var fields map[string]string
		if err := json.Unmarshal(report, &fields); err != nil {
			return nil, err
		}
		key, _ := hex.DecodeString(fields["signing_public_key"])
		h := sha512.New()
		h.Write([]byte("nearai-ephemeral-xwing-" + tc.Algorithm + "-model-key-v1\x00"))
		h.Write(enc)
		h.Write(key)
		h.Write([]byte{0, 0, 0, 1, 'm', 0})
		h.Write(nonce)
		return h.Sum(nil), nil
	}
}

func TestPQClientRechecksGoldenWithCachedPinnedEvidence(t *testing.T) {
	tc := pqKeyCases(t)[0]
	a, quote, _ := attestationFixture(t, Ed25519)
	signing, _ := hex.DecodeString(tc.SigningKey)
	encryption, _ := hex.DecodeString(tc.PublicKey)
	binding, _, err := modelBinding(tc.Algorithm, tc.Model, encryption, signing)
	if err != nil {
		t.Fatal(err)
	}
	var gatewayCalls, modelCalls, posts atomic.Int32
	var fingerprint [32]byte
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts.Add(1)
			http.Error(w, "unexpected inference", http.StatusBadRequest)
			return
		}
		query := r.URL.Query()
		nonce, _ := hex.DecodeString(query.Get("nonce"))
		report := map[string]any{
			"request_nonce": query.Get("nonce"), "signing_algo": tc.Algorithm,
			"signing_address": pqDigest(signing), "signing_public_key": tc.SigningKey,
			"event_log": a.EventLog, "info": map[string]any{"tcb_info": map[string]any{"app_compose": a.AppCompose}},
		}
		var data [64]byte
		response := map[string]any{}
		if query.Has("model") {
			modelCalls.Add(1)
			report["model_name"], report["key_mode"] = query.Get("model"), query.Get("key_mode")
			report["encryption_public_key"] = tc.PublicKey
			data = sha512.Sum512(bytes.Join([][]byte{binding, {0}, nonce}, nil))
			response["model_attestations"] = []any{report}
		} else {
			pin := fingerprint
			if gatewayCalls.Add(1) == 1 {
				pin[0] ^= 1
			}
			report["tls_cert_fingerprint"] = hex.EncodeToString(pin[:])
			domain := []byte("nearai-gateway-key-v1\x00" + tc.Algorithm + "\x00")
			data = sha512.Sum512(bytes.Join([][]byte{domain, signing, {1}, pin[:], nonce}, nil))
			response["gateway_attestation"] = report
		}
		q := quote
		q.ReportData = data[:]
		raw, _ := json.Marshal(q)
		report["intel_quote"], report["report_data"] = string(raw), hex.EncodeToString(data[:])
		json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()
	fingerprint = sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)

	checks := 0
	policy := goldenMeasurementsVerifierFunc(func(_ context.Context, gateway VerifiedAttestation, models []VerifiedAttestation) (*goldenMeasurementsResult, error) {
		checks++
		if gateway.SPKIFingerprint != hex.EncodeToString(fingerprint[:]) || len(models) != 1 || models[0].ModelKeyID != tc.Pin {
			t.Error("expected the pinned Gateway and the verified model key")
		}
		if checks > 1 {
			return nil, goldenError("image")
		}
		return &goldenMeasurementsResult{Digest: "approved"}, nil
	})
	opts := VerificationOptions{CPU: CPUVerifiers{Intel: fakeQuote}}
	client, err := NewInferenceClient(InferenceOptions{
		ClientOptions: ClientOptions{BaseURL: server.URL + "/v1", HTTPClient: server.Client()},
		SigningAlgo:   SigningAlgo(tc.Algorithm), E2EE: true,
		GatewayVerification: opts, ModelVerification: opts, goldenMeasurements: policy,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	_, err = client.Verify(t.Context(), tc.Model)
	requireCode(t, err, "binding.spki_fingerprint_mismatch")
	if modelCalls.Load() != 0 || checks != 0 {
		t.Fatal("Gateway pin mismatch must stop model verification")
	}
	result, err := client.Verify(t.Context(), tc.Model)
	if err != nil || result.goldenMeasurements == nil || result.goldenMeasurements.Digest != "approved" {
		t.Fatalf("retry with valid pin: %v", err)
	}
	body := fixtureJSON(t, map[string]string{"model": tc.Model})
	_, err = client.HTTPClient().Post(server.URL+tc.Path, "application/json", bytes.NewReader(body))
	requireGoldenReason(t, err, "image")
	if checks != 2 || gatewayCalls.Load() != 2 || modelCalls.Load() != 1 || posts.Load() != 0 {
		t.Fatalf("checks=%d gateways=%d models=%d posts=%d", checks, gatewayCalls.Load(), modelCalls.Load(), posts.Load())
	}
}

func TestPQRefreshesCachedEvidenceOnce(t *testing.T) {
	blockGoldenDownloads(t)
	catalog := goldenCatalog(t)
	owner := &inferenceClient{options: InferenceOptions{goldenMeasurements: catalog}}
	model := goldenModelReport(t)
	gateway := func(digest string) *session {
		report := goldenGatewayReport(t, digest)
		return &session{result: AttestationVerificationResult{Gateway: &report}}
	}
	for _, source := range []string{"model", "gateway"} {
		t.Run(source, func(t *testing.T) {
			stale := gateway("cd")
			check := owner.pqPreflight(false)
			if source == "gateway" {
				check.cachedGateway = stale
			}

			_, err := owner.checkPQMeasurements(t.Context(), check, stale, model, source == "model")
			if !errors.Is(err, errRefreshPQEvidence) {
				t.Fatalf("expected evidence refresh, got %v", err)
			}

			check.refresh = true
			_, err = owner.checkPQMeasurements(t.Context(), check, stale, model, true)
			requireGoldenReason(t, err, "image")

			result, err := owner.checkPQMeasurements(t.Context(), check, gateway("ab"), model, false)
			if err != nil || result == nil || result.Digest != catalog.Digest() {
				t.Fatalf("fresh evidence did not verify with the original catalog: %v", err)
			}
		})
	}
}

func TestEncryptedModelAPIRoot(t *testing.T) {
	for _, tc := range pqKeyCases(t) {
		t.Run(tc.Algorithm, func(t *testing.T) {
			key, _ := hex.DecodeString(tc.SigningKey)
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				switch r.URL.Path {
				case "/tenant/v1/attestation/report":
					report := map[string]string{
						"model_name":            "m",
						"key_mode":              "ephemeral",
						"request_nonce":         r.URL.Query().Get("nonce"),
						"signing_algo":          tc.Algorithm,
						"signing_address":       pqDigest(key),
						"signing_public_key":    tc.SigningKey,
						"encryption_public_key": tc.PublicKey,
					}
					_ = json.NewEncoder(w).Encode(map[string]any{
						"model_attestations": []map[string]string{report},
					})
				case "/tenant/v1/chat/completions":
					if r.Method != http.MethodPost || r.Header.Get("X-Signing-Algo") != tc.Algorithm {
						t.Error("expected encrypted POST with selected algorithm")
					}
					w.WriteHeader(http.StatusForbidden)
				case "/tenant/v1/signature/r":
					w.WriteHeader(http.StatusForbidden)
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()

			root := server.URL + "/tenant/v1"
			client, err := NewInferenceClient(InferenceOptions{
				ClientOptions: ClientOptions{BaseURL: root, HTTPClient: server.Client()},
				E2EE:          true,
				SigningAlgo:   SigningAlgo(tc.Algorithm),
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()

			send := func(url string) error {
				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, strings.NewReader(`{"model":"m"}`))
				if err != nil {
					t.Fatal(err)
				}
				_, err = client.RoundTrip(req)
				return err
			}
			for _, url := range []string{server.URL + "/v1/chat/completions", root + "/chat/completions?q=1", root + "/other/chat/completions"} {
				requireCode(t, send(url), "api.invalid_input")
			}
			if calls.Load() != 0 {
				t.Fatal("invalid request reached the transport")
			}

			_, err = client.loadSession(t.Context(), gatewaySessionKey, false, func(context.Context) (*session, error) {
				return &session{api: client.api}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			_, transport, cacheKey, err := client.modelTransport(t.Context(), "m", false)
			if err != nil {
				t.Fatal(err)
			}
			defer client.releasePQClient(cacheKey, transport)
			transport.VerifyQuoteWithChallenge = pqTestVerifier(tc)

			requireCode(t, send(root+"/chat/completions"), "api.http_status")
			_, err = transport.lookupReceipt(t.Context(), &pqRecord{ID: "r"}, VerifiedAttestation{})
			requireCode(t, err, "api.http_status")
			if calls.Load() != 3 {
				t.Fatalf("got %d requests, want attestation, inference and receipt", calls.Load())
			}
		})
	}
}

func TestPQCloseCancelsInference(t *testing.T) {
	for _, phase := range []string{"attestation", "stream"} {
		t.Run(phase, func(t *testing.T) {
			tc := pqKeyCases(t)[0]
			key, _ := hex.DecodeString(tc.SigningKey)
			var posts atomic.Int32
			active := make(chan struct{})
			release := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					if phase == "attestation" {
						close(active)
						<-release
					}
					json.NewEncoder(w).Encode(map[string]any{"model_attestations": []map[string]string{{
						"model_name": "m", "key_mode": "ephemeral", "request_nonce": r.URL.Query().Get("nonce"),
						"signing_algo": tc.Algorithm, "signing_address": pqDigest(key),
						"signing_public_key": tc.SigningKey, "encryption_public_key": tc.PublicKey,
					}}})
					return
				}
				attempt := posts.Add(1)
				if phase == "stream" && attempt == 1 {
					// A closed connection before headers is eligible for one retry.
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					conn.Close()
					return
				}
				if phase == "attestation" {
					w.WriteHeader(400)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				w.(http.Flusher).Flush()
				select {
				case <-r.Context().Done():
				case <-release:
				}
			}))
			defer server.Close()
			defer close(release)

			c, err := NewInferenceClient(InferenceOptions{
				ClientOptions: ClientOptions{BaseURL: server.URL + "/v1", HTTPClient: server.Client()},
				E2EE:          true,
				SigningAlgo:   SigningAlgo(tc.Algorithm),
				MaxRetries:    1,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_, err = c.loadSession(t.Context(), gatewaySessionKey, false, func(context.Context) (*session, error) {
				return &session{api: c.api}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			_, transport, k, err := c.modelTransport(t.Context(), "m", false)
			if err != nil {
				t.Fatal(err)
			}
			defer c.releasePQClient(k, transport)
			transport.VerifyQuoteWithChallenge = pqTestVerifier(tc)

			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/v1/chat/completions", nil)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				resp, err := c.retryInference(ctx, func() (*http.Response, error) {
					return c.sendPQ(req, "/v1/chat/completions", "m", []byte(`{"model":"m","stream":true}`), 0)
				})
				if err == nil {
					defer resp.Body.Close()
					close(active)
					_, err = io.ReadAll(resp.Body)
				}
				done <- err
			}()

			select {
			case <-active:
			case err := <-done:
				t.Fatalf("ended before close: %v", err)
			case <-ctx.Done():
				t.Fatal("request never started")
			}
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("expected cancelled inference")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("close left a pending request")
			}

			if phase == "attestation" && posts.Load() != 0 {
				t.Fatal("posted after close")
			}
			if phase == "stream" && posts.Load() != 2 {
				t.Fatalf("got %d inference attempts", posts.Load())
			}
		})
	}
}

func TestPQReplicaRecovery(t *testing.T) {
	failures := []struct {
		status int
		code   string
	}{
		{429, "rate_limit_exceeded"},
		{503, ""},
		{429, "ephemeral_replica_unavailable"},
		{503, "ephemeral_replica_unavailable"},
		{409, "stale_model_key"},
		{503, ""},
	}
	for _, tc := range pqKeyCases(t) {
		t.Run(tc.Algorithm, func(t *testing.T) {
			signing, _ := hex.DecodeString(tc.SigningKey)
			alternate := bytes.Clone(signing)
			alternate[0] ^= 1
			rejected := bytes.Clone(signing)
			rejected[0] ^= 2
			verify := pqTestVerifier(tc)
			var checks int

			var gets, posts atomic.Int32
			pins := make(chan string, len(failures))
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					i := int(posts.Add(1)) - 1
					if i >= len(failures) {
						t.Error("unexpected replay")
						w.WriteHeader(400)
						return
					}
					pins <- r.Header.Get("X-Model-Pub-Key")
					w.Header().Set("Retry-After-Ms", "0")
					w.WriteHeader(failures[i].status)
					json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": failures[i].code}})
					return
				}
				gets.Add(1)
				var reports []map[string]string
				for _, key := range [][]byte{signing, rejected, alternate} {
					reports = append(reports, map[string]string{
						"model_name": "m", "key_mode": "ephemeral", "request_nonce": r.URL.Query().Get("nonce"),
						"signing_algo": tc.Algorithm, "signing_address": pqDigest(key),
						"signing_public_key": hex.EncodeToString(key), "encryption_public_key": tc.PublicKey,
					})
				}
				json.NewEncoder(w).Encode(map[string]any{"model_attestations": reports})
			}))
			defer server.Close()

			client := pqClient{
				BaseURL: server.URL + "/v1/", HTTP: server.Client(), Algorithm: tc.Algorithm,
				VerifyQuoteWithChallenge: func(ctx context.Context, report json.RawMessage, nonce []byte) ([]byte, error) {
					checks++
					if bytes.Contains(report, []byte(hex.EncodeToString(rejected))) {
						return nil, errors.New("rejected quote")
					}
					return verify(ctx, report, nonce)
				},
			}
			var got []string
			for i, failure := range failures {
				_, err := client.exchange(t.Context(), "/v1/embeddings", json.RawMessage(`{"model":"m"}`), client.HTTP, nil)
				var pq *Error
				if !errors.As(err, &pq) || pq.Details["status"] != failure.status || int(posts.Load()) != i+1 {
					t.Fatalf("call %d: %v, %d POSTs", i, err, posts.Load())
				}
				if i == 0 && (checks != 3 || len(client.evidence.Load().candidates) != 2) {
					t.Fatal("expected both valid replicas to be verified before inference")
				}
				got = append(got, <-pins)
			}

			first, second := got[0], got[3]
			if first == second || !slices.Equal(got[:4], []string{first, first, first, second}) || got[4] == got[5] || gets.Load() != 2 {
				t.Fatalf("unexpected pin sequence after %d reports", gets.Load())
			}

			posts.Store(0)
			owner := &inferenceClient{ctx: t.Context()}
			ctx := WithMaxRetries(t.Context(), 4)
			_, err := owner.retryInference(ctx, func() (*http.Response, error) {
				return client.exchange(ctx, "/v1/embeddings", json.RawMessage(`{"model":"m"}`), client.HTTP, nil)
			})

			requireCode(t, err, "api.http_status")
			if posts.Load() != 3 {
				t.Fatalf("expected two retries then a key rejection, got %d POSTs", posts.Load())
			}
		})
	}
}

func TestPQFreshAndCachedChallenge(t *testing.T) {
	for _, tc := range pqKeyCases(t) {
		t.Run(tc.Algorithm, func(t *testing.T) {
			enc, err := hex.DecodeString(tc.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			signing, err := hex.DecodeString(tc.SigningKey)
			if err != nil {
				t.Fatal(err)
			}
			var gets, posts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					posts.Add(1)
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}

				nonce := r.URL.Query().Get("nonce")
				if gets.Add(1) == 1 {
					nonce = hex.EncodeToString(make([]byte, 32))
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"model_attestations": []map[string]string{{
					"model_name":            "m",
					"key_mode":              "ephemeral",
					"request_nonce":         nonce,
					"signing_algo":          tc.Algorithm,
					"signing_address":       pqDigest(signing),
					"signing_public_key":    tc.SigningKey,
					"encryption_public_key": tc.PublicKey,
				}}})
			}))
			defer server.Close()

			var expected []byte
			mismatch := errors.New("GPU challenge mismatch")
			verify := func(_ context.Context, report json.RawMessage, nonce []byte) ([]byte, error) {
				if expected != nil {
					if !bytes.Equal(expected, nonce) {
						t.Fatal("cache changed original challenge")
					}
					return nil, mismatch
				}

				expected = bytes.Clone(nonce)
				h := sha512.New()
				h.Write([]byte("nearai-ephemeral-xwing-" + tc.Algorithm + "-model-key-v1\x00"))
				h.Write(enc)
				h.Write(signing)
				h.Write([]byte{0, 0, 0, 1, 'm', 0})
				h.Write(nonce)
				clear(nonce)
				clear(report)
				return h.Sum(nil), nil
			}
			client := pqClient{
				BaseURL:                  server.URL + "/v1/",
				HTTP:                     server.Client(),
				Algorithm:                tc.Algorithm,
				VerifyQuoteWithChallenge: verify,
			}
			request := func() error {
				_, err := client.exchange(t.Context(), "/v1/embeddings", json.RawMessage(`{"model":"m"}`), client.HTTP, nil)
				return err
			}
			if err := request(); err == nil || expected != nil || posts.Load() != 0 {
				t.Fatal("accepted mismatched nonce")
			}
			var replica *Error
			if err := request(); !errors.As(err, &replica) || replica.Details["status"] != 503 {
				t.Fatalf("expected one POST: %v", err)
			}
			if err := request(); !errors.Is(err, mismatch) || gets.Load() != 2 || posts.Load() != 1 {
				t.Fatalf("cached challenge verification failed: %v", err)
			}
		})
	}
}

func TestPQBoundedRead(t *testing.T) {
	if _, err := pqRead(bytes.NewReader([]byte("12345")), 4); err == nil {
		t.Fatal("accepted oversized response")
	}
	if data, err := pqRead(bytes.NewReader([]byte("1234")), 4); err != nil || string(data) != "1234" {
		t.Fatal(err)
	}
}

func TestRetireConcurrentModelKeys(t *testing.T) {
	client := &pqClient{}
	current := &pqEvidence{candidates: []pqCandidate{{pin: []byte{1}, signing: []byte{1}, encryption: []byte{2}}}}
	client.evidence.Store(current)

	var wg sync.WaitGroup
	for i := 3; i < 40; i++ {
		wg.Go(func() { client.retire([]byte{2}, []byte{byte(i)}) })
	}
	wg.Wait()

	next := client.evidence.Load()
	if len(next.retired) != 37 || len(next.candidates) != 1 {
		t.Fatal("lost a rejection or removed an unrelated selection")
	}
	client.retire([]byte{2}, []byte{1})
	if len(client.evidence.Load().candidates) != 0 || !client.retired([]byte{2}, []byte{1}) {
		t.Fatal("retired key still selected")
	}
}

func TestPendingResponseID(t *testing.T) {
	c := &inferenceClient{responseTTL: time.Hour, responses: make(map[string]*responseRecord)}
	release, err := c.reserveID("a", 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.reserveID("a", 0)
	requireCode(t, err, "api.duplicate_completion_id")
	release()

	if err = c.storeResponse("a", 0, responseRecord{}); err != nil {
		t.Fatal(err)
	}
	_, err = c.reserveID("a", 0)
	requireCode(t, err, "api.duplicate_completion_id")
	c.ClearResponseCache()
	release, err = c.reserveID("a", 1)
	if err != nil {
		t.Fatal(err)
	}
	release()
}

func TestModelHeadersAndReceiptStatus(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method == "POST" {
			if r.Header.Get("Idempotency-Key") != "once" ||
				r.Header.Get("X-Signing-Algo") != "ml-dsa-65" ||
				r.Header.Get("Authorization") != "" ||
				r.Header.Get("X-Client-Pub-Key") != "" {
				t.Error("incorrect request headers")
			}
		} else if r.Header.Get("Idempotency-Key") != "" {
			t.Error("request header on lookup")
		}
		w.WriteHeader(403)
	}))
	defer server.Close()
	c := &pqClient{BaseURL: server.URL + "/v1/", HTTP: server.Client(), Algorithm: "ml-dsa-65"}
	headers := http.Header{
		"Idempotency-Key":  {"once"},
		"Authorization":    {"ignored"},
		"X-Client-Pub-Key": {"ignored"},
		"X-Signing-Algo":   {"ignored"},
	}
	_, err := c.send(t.Context(), "/v1/embeddings", []byte("{}"), "pin", headers)
	requireCode(t, err, "api.http_status")

	_, err = c.lookupReceipt(t.Context(), &pqRecord{ID: "a"}, VerifiedAttestation{})
	var failure *Error
	if !errors.As(err, &failure) || failure.Code != "api.http_status" ||
		failure.Retryable || failure.Details["status"] != 403 ||
		failure.Details["resource"] != "completion_signature" || calls.Load() != 2 {
		t.Fatalf("unexpected receipt result: %v", err)
	}
}

func TestModelBodyConcurrentClose(t *testing.T) {
	reader, writer := io.Pipe()
	defer writer.Close()
	var calls atomic.Int32
	closeWire := sync.OnceValue(func() error { calls.Add(1); return nil })
	body := pqBody{reader, closeWire}
	var wg sync.WaitGroup
	wg.Go(func() { _ = closeWire() })
	wg.Go(func() { _ = body.Close() })
	wg.Go(func() { _ = body.Close() })
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatal("wire closed more than once")
	}
}

// Seal the shared response frames for the current request.
func pqResponseFrame(t *testing.T, x *pqExchange, tc pqKeyCase, kind byte, seq uint64) string {
	t.Helper()
	salt, err := hex.DecodeString(tc.Salt)
	if err != nil {
		t.Fatal(err)
	}
	suffix := string([]byte{0, x.pin[0]}) + string(x.id[:]) + string(salt)
	key, err := x.sender.Export("nearai-e2ee-response-key-v4"+suffix, 32)
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := x.sender.Export("nearai-e2ee-response-nonce-v4"+suffix, 12)
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint64(nonce[4:], binary.BigEndian.Uint64(nonce[4:])^seq)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}

	frame, err := hex.DecodeString(tc.Frames[seq].Frame)
	if err != nil {
		t.Fatal(err)
	}
	aad := bytes.Join([][]byte{
		append([]byte(e2eeV4ResponseDomain), x.pin...), x.id[:], salt, []byte(tc.Path),
		{pqFlag(tc.Stream)}, {kind}, binary.BigEndian.AppendUint64(nil, seq),
	}, []byte{0})
	aad = append(aad, pqFlag(kind != e2eeV4FrameKindStreamEvent))
	return hex.EncodeToString(aead.Seal(salt, nonce, frame, aad))
}

// The clear response frames depend only on the format.
func pqResponseCases(t *testing.T) []pqKeyCase {
	t.Helper()
	profiles := pqKeyCases(t)
	var cases []pqKeyCase
	for _, profile := range profiles {
		for _, response := range profiles {
			tc := profile
			tc.Stream, tc.Frames = response.Stream, response.Frames
			cases = append(cases, tc)
		}
	}
	return cases
}

func pqTestResponse(t *testing.T, tc pqKeyCase) (*PreparedE2EEChatRequest, string) {
	t.Helper()
	body := fixtureJSON(t, map[string]any{"model": tc.Model, "stream": tc.Stream})
	request := httptest.NewRequest(http.MethodPost, tc.Path, bytes.NewReader(body))
	prepared, err := PrepareE2EEChatRequest(request, E2EEModelKeys{
		E2EEModelKey:        E2EEModelKey{SigningAlgo: SigningAlgo(tc.Algorithm), PublicKey: tc.SigningKey},
		EncryptionPublicKey: tc.PublicKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !tc.Stream {
		response := pqResponseFrame(t, prepared.pq, tc, e2eeV4FrameKindResponse, 0)
		return prepared, string(fixtureJSON(t, map[string]string{"encrypted_response": response}))
	}
	event := pqResponseFrame(t, prepared.pq, tc, e2eeV4FrameKindStreamEvent, 0)
	end := pqResponseFrame(t, prepared.pq, tc, e2eeV4FrameKindStreamEnd, 1)
	wire := "data: " + string(fixtureJSON(t, map[string]string{"encrypted_event": event})) + "\n\n" +
		"data: " + string(fixtureJSON(t, map[string]string{"encrypted_end": end})) + "\n\ndata: [DONE]\n\n"
	return prepared, wire
}

func TestPQClientRegistersOnlyCompleteResponses(t *testing.T) {
	for _, tc := range pqResponseCases(t) {
		t.Run(tc.Algorithm+"/stream="+strconv.FormatBool(tc.Stream), func(t *testing.T) {
			params := mldsa.MLDSA65()
			if SigningAlgo(tc.Algorithm) == MLDSA87 {
				params = mldsa.MLDSA87()
			}
			key, err := mldsa.GenerateKey(params)
			if err != nil {
				t.Fatal(err)
			}
			signing := key.PublicKey().Bytes()
			tc.SigningKey = hex.EncodeToString(signing)
			prepared, wire := pqTestResponse(t, tc)
			body, err := io.ReadAll(prepared.Request.Body)
			if err != nil {
				t.Fatal(err)
			}
			pin := prepared.Request.Header.Get("X-Model-Pub-Key")
			record := pqRecord{Algorithm: tc.Algorithm, Address: pqDigest(signing)}
			prepared.pq.verified = VerifiedAttestation{
				ModelKeyID: pin, SigningPublicKey: tc.SigningKey,
				Signer: SigningIdentity{SigningAlgo: SigningAlgo(tc.Algorithm), SigningAddress: record.Address},
			}
			if err := record.setTranscript(pin, prepared.ResponseContext().RequestNonce, tc.Path, tc.Model, tc.Stream, body, pqDigest([]byte(wire))); err != nil {
				t.Fatal(err)
			}
			signature, err := key.Sign(nil, []byte(record.Text), nil)
			if err != nil {
				t.Fatal(err)
			}
			receipt := fixtureJSON(t, map[string]string{
				"signing_algo": tc.Algorithm, "signing_address": record.Address, "signature_kind": "provider_tee",
				"text": record.Text, "signature": hex.EncodeToString(signature),
			})
			var lookups atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				lookups.Add(1)
				if r.URL.Path != "/v1/signature/r.1" {
					t.Errorf("unexpected lookup: %s", r.URL.Path)
				}
				w.Write(receipt)
			}))
			defer server.Close()
			client, err := NewInferenceClient(InferenceOptions{SigningAlgo: SigningAlgo(tc.Algorithm), E2EE: true})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			transport := pqClient{HTTP: server.Client(), BaseURL: server.URL + "/v1/", Algorithm: tc.Algorithm}
			generation := client.responseCacheGeneration()
			callbacks := &pqCallbacks{
				reserve:  func(id string) (func(), error) { return client.reserveID(id, generation) },
				register: func(id string, receipt responseRecord) error { return client.storeResponse(id, generation, receipt) },
			}
			decode := func(response string) error {
				return transport.decodeBody(strings.NewReader(response), io.Discard, prepared.pq, body, signing, callbacks)
			}
			if tc.Stream {
				requireCode(t, decode(strings.TrimSuffix(wire, "data: [DONE]\n\n")), "e2ee.decryption_failed")
				_, err := client.VerifyResponse(t.Context(), "r.1")
				requireCode(t, err, "api.completion_not_found")
				if lookups.Load() != 0 {
					t.Fatal("partial response triggered a receipt lookup")
				}
			}
			if err := decode(wire); err != nil {
				t.Fatal(err)
			}
			result, err := client.VerifyResponse(t.Context(), "r.1")
			if err != nil || result.Signature.SignedText != record.Text || lookups.Load() != 1 {
				t.Fatalf("receipt after complete response: %v, %d lookups", err, lookups.Load())
			}
			if len(result.Attestations) != 1 || result.Attestations[0].ModelKeyID != pin {
				t.Fatal("receipt did not retain the selected model key")
			}
		})
	}
}

func TestStandalonePQResponseRoundTrip(t *testing.T) {
	for _, tc := range pqResponseCases(t) {
		t.Run(tc.Algorithm+"/stream="+strconv.FormatBool(tc.Stream), func(t *testing.T) {
			prepared, wire := pqTestResponse(t, tc)

			if tc.Stream {
				read := func(body string) ([]byte, error) {
					stream := prepared.DecryptSSE(io.NopCloser(strings.NewReader(body)))
					defer stream.Close()
					return io.ReadAll(stream)
				}
				_, err := read(strings.TrimSuffix(wire, "data: [DONE]\n\n"))
				requireCode(t, err, "e2ee.decryption_failed")
				got, err := read(wire)
				if err != nil {
					t.Fatal(err)
				}
				first, rest, _ := bytes.Cut(got, []byte("\n\n"))
				if string(rest) != "data: [DONE]\n\n" {
					t.Fatalf("unexpected stream ending: %s", rest)
				}
				data, _ := sseData(first)
				var chunk struct{ ID, Delta string }
				if json.Unmarshal([]byte(data), &chunk) != nil || chunk.ID != "r.1" || chunk.Delta != "金" {
					t.Fatalf("unexpected stream: %s", got)
				}
			} else {
				got, err := prepared.DecryptJSON([]byte(wire))
				if err != nil {
					t.Fatal(err)
				}
				var value struct{ ID, Result string }
				if json.Unmarshal(got, &value) != nil || value.ID != "r.1" || value.Result != "ok" {
					t.Fatalf("unexpected response: %s", got)
				}
			}
		})
	}
}

func TestStandaloneModelKeys(t *testing.T) {
	for _, tc := range pqKeyCases(t) {
		t.Run(tc.Algorithm, func(t *testing.T) {
			request := func(path string) *http.Request {
				body, _ := json.Marshal(map[string]string{"model": tc.Model})
				req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
				req.Header.Set("X-Client-Pub-Key", "stale")
				return req
			}
			key := E2EEModelKey{SigningAlgo: SigningAlgo(tc.Algorithm), PublicKey: tc.SigningKey}
			keys := E2EEModelKeys{E2EEModelKey: key, EncryptionPublicKey: tc.PublicKey}

			prepared, err := PrepareE2EEChatRequest(request("/v1/chat/completions"), keys)
			if err != nil {
				t.Fatal(err)
			}
			h := prepared.Request.Header
			if h.Get("X-Model-Pub-Key") != tc.Pin || h.Get("X-Key-Mode") != "ephemeral" || h.Get("X-Client-Pub-Key") != "" || h.Get("X-Signing-Algo") != tc.Algorithm {
				t.Fatal("incorrect v4 headers")
			}
			original := prepared.ResponseContext()
			if len(original.RequestNonce) != 16 || original.EndpointPath != "/v1/chat/completions" {
				t.Fatal("missing receipt context")
			}
			original.RequestNonce[0] ^= 1
			if bytes.Equal(original.RequestNonce, prepared.ResponseContext().RequestNonce) {
				t.Fatal("nonce is mutable")
			}

			emb, err := PrepareE2EEV4Request(request("/v1/embeddings"), keys, "", "ephemeral")
			if err != nil {
				t.Fatal(err)
			}
			if emb.ResponseContext().EndpointPath != "/v1/embeddings" || bytes.Equal(emb.ResponseContext().RequestNonce, prepared.ResponseContext().RequestNonce) {
				t.Fatal("incorrect embedding context")
			}
			if _, err := emb.DecryptJSON(nil); err == nil {
				t.Fatal("accepted missing ciphertext")
			}
			if _, err := PrepareE2EEChatRequestWithVersion(request("/v1/chat/completions"), keys, E2EEVersion3); err == nil {
				t.Fatal("accepted v3")
			}
			if _, err := PrepareE2EEChatRequest(request("/v1/chat/completions"), key); err == nil {
				t.Fatal("accepted missing encryption key")
			}
			keys.EncryptionPublicKey = tc.SigningKey
			if _, err := PrepareE2EEChatRequest(request("/v1/chat/completions"), keys); err == nil {
				t.Fatal("accepted signing key for encryption")
			}
		})
	}
}
