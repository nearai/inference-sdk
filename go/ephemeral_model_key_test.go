package nearai

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestEphemeralModelKeyBinding(t *testing.T) {
	payload, err := os.ReadFile("../test-fixtures/ephemeral-model-key.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Model, Signer, Nonce string
		ReportData           string `json:"report_data"`
		ECDSAPublicKey       string `json:"ecdsa_public_key"`
		ECDSAReportData      string `json:"ecdsa_report_data"`
	}
	if err := json.Unmarshal(payload, &fixture); err != nil {
		t.Fatal(err)
	}
	signer, err := hex.DecodeString(fixture.Signer)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := hex.DecodeString(fixture.ReportData)
	if err != nil {
		t.Fatal(err)
	}

	got := ephemeralModelBinding(signer, fixture.Model, Ed25519)
	if !bytes.Equal(got[:], expected[:32]) {
		t.Fatal("report does not match the proxy binding")
	}
	if got == ephemeralModelBinding(signer, "different-model", Ed25519) ||
		got == ephemeralModelBinding(bytes.Repeat([]byte{0x11}, 32), fixture.Model, Ed25519) ||
		bytes.Equal(got[:], signer) {
		t.Fatal("unexpected binding match")
	}

	key, err := hex.DecodeString(fixture.ECDSAPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	got = ephemeralModelBinding(key, fixture.Model, ECDSA)
	if hex.EncodeToString(got[:])+fixture.Nonce != fixture.ECDSAReportData {
		t.Fatal("ECDSA report does not match the proxy binding")
	}
	if got == ephemeralModelBinding(key, fixture.Model, Ed25519) ||
		got == ephemeralModelBinding(bytes.Repeat([]byte{0x11}, 64), fixture.Model, ECDSA) {
		t.Fatal("unexpected ECDSA binding match")
	}
}

func TestEphemeralModeRequiresGatewayV4(t *testing.T) {
	for _, options := range []InferenceOptions{
		{E2EE: true, E2EEVersion: E2EEVersion3, ModelKeyMode: "ephemeral"},
		{E2EEVersion: E2EEVersion4, ModelKeyMode: "ephemeral"},
	} {
		if _, err := NewInferenceClient(options); err == nil {
			t.Fatal("invalid ephemeral configuration was accepted")
		}
	}
}

func TestFetchAndVerifyEphemeralModelAttestation(t *testing.T) {
	for _, algo := range []SigningAlgo{Ed25519, ECDSA} {
		t.Run(string(algo), func(t *testing.T) {
			testFetchAndVerifyEphemeralModelAttestation(t, algo)
		})
	}
}

func testFetchAndVerifyEphemeralModelAttestation(t *testing.T, algo SigningAlgo) {
	const model = "canonical/model"
	cloud := newFakeCloud(t)
	if algo == ECDSA {
		cloud.useECDSA()
	}
	server := httptest.NewServer(cloud)
	defer server.Close()
	ctx := context.Background()
	client, err := NewAttestationClient(ClientOptions{APIKey: "test", BaseURL: server.URL + "/v1"})
	if err != nil {
		t.Fatal(err)
	}

	fetched, err := client.FetchModelAttestations(ctx, model, FetchOptions{
		SigningAlgo: algo,
		KeyMode:     "ephemeral",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(fetched.Attestations) != 1 {
		t.Fatalf("got %d reports", len(fetched.Attestations))
	}

	report, binding := fetched.Attestations[0], fetched.ClientBinding
	options := VerificationOptions{CPU: CPUVerifiers{Intel: fakeQuote}}
	if _, err := VerifyModelAttestation(ctx, report, binding, options); err != nil {
		t.Fatal(err)
	}

	kms := report
	evidence, err := fakeQuote(ctx, report.IntelQuote)
	if err != nil {
		t.Fatal(err)
	}
	evidence.ReportData = bytes.Clone(evidence.ReportData)
	clear(evidence.ReportData[:32])
	address, _ := hex.DecodeString(report.Signer.SigningAddress)
	copy(evidence.ReportData[:32], address)
	raw, _ := json.Marshal(evidence)
	kms.IntelQuote = string(raw)
	kms.ReportedQuoteData = hex.EncodeToString(evidence.ReportData)
	_, err = VerifyModelAttestation(ctx, kms, binding, options)
	requireCode(t, err, "binding.report_data_mismatch")

	wrongAlgo := binding
	if algo == ECDSA {
		wrongAlgo.SigningAlgo = Ed25519
	} else {
		wrongAlgo.SigningAlgo = ECDSA
	}
	_, err = VerifyModelAttestation(ctx, report, wrongAlgo, options)
	requireCode(t, err, "binding.model_public_key_mismatch")

	report.ModelName = "another/model"
	binding.ModelName = report.ModelName
	_, err = VerifyModelAttestation(ctx, report, binding, options)
	requireCode(t, err, "binding.report_data_mismatch")
}

func TestCreateChatCompletionSurfacesStaleKeyAndReattestsOnCallerRetry(t *testing.T) {
	for _, algo := range []SigningAlgo{Ed25519, ECDSA} {
		t.Run(string(algo), func(t *testing.T) { testStaleModelKey(t, algo) })
	}
}

func testStaleModelKey(t *testing.T, algo SigningAlgo) {
	cloud := newFakeCloud(t)
	if algo == ECDSA {
		cloud.useECDSA()
	}
	cloud.tee = true
	var submitted atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			cloud.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("X-Key-Mode") != "ephemeral" {
			t.Error("missing ephemeral key mode")
		}
		if r.Header.Get("X-Signing-Algo") != string(algo) || r.Header.Get("X-Model-Pub-Key") != cloud.a.SigningPublicKey {
			t.Error("incorrect signing algorithm or model pin")
		}
		submitted.Add(1)
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":{"code":"stale_model_key"}}`))
	})
	client, _ := fakeClient(t, handler, func(o *InferenceOptions) {
		o.E2EE = true
		o.E2EEVersion = 0
		o.ModelKeyMode = "ephemeral"
		o.SigningAlgo = algo
	})

	for attempt := int32(1); attempt <= 2; attempt++ {
		_, err := client.CreateChatCompletion(context.Background(), chatRequest())

		requireCode(t, err, "api.stale_model_key")
		var sdkErr *Error
		if !errors.As(err, &sdkErr) || sdkErr.Retryable ||
			sdkErr.Details["provider_error_code"] != "stale_model_key" {
			t.Fatalf("unexpected stale-key error: %v", err)
		}
		if submitted.Load() != attempt || cloud.modelReports.Load() != attempt {
			t.Fatal("expected one attestation and one dispatch per caller request")
		}
	}
}

func TestEphemeralSelectionPinsReceiptSigner(t *testing.T) {
	request := []byte(`{"model":"canonical/model"}`)
	response := []byte(`{"id":"receipt"}`)
	text := "canonical/model:" + hashText(request) + ":" + hashText(response)
	keys := []ed25519.PrivateKey{
		ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)),
		ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32)),
	}
	s := &session{}
	for _, key := range keys {
		public := hex.EncodeToString(key.Public().(ed25519.PublicKey))
		s.result.Models = append(s.result.Models, VerifiedAttestation{
			Signer: SigningIdentity{Ed25519, public}, SigningPublicKey: public,
		})
	}
	// Ineligible evidence must not change the selection range.
	s.result.Models = append(s.result.Models,
		VerifiedAttestation{Signer: SigningIdentity{Ed25519, "missing-key"}},
		VerifiedAttestation{Signer: SigningIdentity{ECDSA, "other-algorithm"}, SigningPublicKey: "other-key"},
	)
	options := InferenceOptions{SigningAlgo: Ed25519, ModelKeyMode: "ephemeral"}
	for chosen := range keys {
		s.selected = selectModelAttestation(s, options, func(count int) int {
			if count != 2 {
				t.Fatalf("eligible count = %d", count)
			}
			return chosen
		})
		if s.selected != &s.result.Models[chosen] {
			t.Fatal("wrong selected report")
		}
		for signer, key := range keys {
			sig := CompletionSignature{
				Kind: "provider_tee", SignedText: text,
				Signer:    s.result.Models[signer].Signer,
				Signature: hex.EncodeToString(ed25519.Sign(key, []byte(text))),
			}
			err := VerifyModelResponse(request, response, sig, *s.selected)
			if signer == chosen {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				requireCode(t, err, "signature.signer_mismatch")
			}
		}
	}
	noRandom := func(int) int { t.Fatal("unexpected random selection"); return 0 }
	options.ModelKeyMode = ""
	if selectModelAttestation(s, options, noRandom) != &s.result.Models[0] {
		t.Fatal("default selection changed")
	}
	options.ModelKeyMode = "ephemeral"
	s.result.Models = s.result.Models[:1]
	if selectModelAttestation(s, options, noRandom) != &s.result.Models[0] {
		t.Fatal("single report not selected")
	}
	s.result.Models = nil
	if selectModelAttestation(s, options, noRandom) != nil {
		t.Fatal("selected absent report")
	}
}

func TestSharedEphemeralVectors(t *testing.T) {
	payload, err := os.ReadFile("../test-fixtures/ephemeral-model-key.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Nonce   string
		Vectors []struct {
			Algorithm SigningAlgo
			Model     string
			Key       string `json:"public_key"`
			TLS       string `json:"tls_fingerprint"`
			Report    string `json:"report_data"`
		}
	}
	if err := json.Unmarshal(payload, &fixture); err != nil {
		t.Fatal(err)
	}
	for _, vector := range fixture.Vectors {
		key, err := hex.DecodeString(vector.Key)
		if err != nil {
			t.Fatal(err)
		}
		report, quote, _ := attestationFixture(t, vector.Algorithm)
		report.KeyMode, report.ModelName, report.Nonce = "ephemeral", vector.Model, fixture.Nonce
		report.SigningPublicKey = vector.Key
		report.Signer.SigningAddress = vector.Key
		if vector.Algorithm == ECDSA {
			report.Signer.SigningAddress = hex.EncodeToString(keccak(key)[12:])
		}
		report.SPKIFingerprint = vector.TLS
		quote.ReportData, err = hex.DecodeString(vector.Report)
		if err != nil {
			t.Fatal(err)
		}
		binding := ClientBinding{KeyMode: "ephemeral", Nonce: fixture.Nonce, ModelName: vector.Model, SigningAlgo: vector.Algorithm}
		opts := VerificationOptions{CPU: CPUVerifiers{Intel: fixedQuote(quote)}}
		_, err = VerifyModelAttestation(t.Context(), report, binding, opts)
		if vector.TLS != "" {
			requireCode(t, err, "input.invalid")
			report.SPKIFingerprint = ""
			_, err = VerifyModelAttestation(t.Context(), report, binding, opts)
			requireCode(t, err, "binding.report_data_mismatch")
		} else if err != nil {
			t.Fatalf("verify %s report for %s: %v", vector.Algorithm, vector.Model, err)
		}
	}
}

func TestModelReplicaVerification(t *testing.T) {
	data, err := os.ReadFile("../test-fixtures/model-replicas.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Reports         []string
		DefaultErrors   []string `json:"default_errors"`
		EphemeralErrors []string `json:"ephemeral_errors"`
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		for mode, want := range map[string][]string{"default": tc.DefaultErrors, "ephemeral": tc.EphemeralErrors} {
			t.Run(mode+"/"+strings.Join(tc.Reports, "-"), func(t *testing.T) {
				f := newFakeCloud(t)
				f.tee = true
				f.modelReplicas = tc.Reports
				client, _ := fakeClient(t, f, func(o *InferenceOptions) {
					o.E2EE = true
					o.E2EEVersion = E2EEVersion4
					if mode == "ephemeral" {
						o.ModelKeyMode = mode
					}
				})
				result, err := client.Verify(t.Context(), "canonical/model")
				if f.modelReports.Load() != 1 {
					t.Fatalf("expected one model attestation request, got %d", f.modelReports.Load())
				}
				if len(want) > 0 {
					var failure *Error
					if !errors.As(err, &failure) || !slices.Contains(want, failure.Code) {
						t.Fatalf("want one of %v, got %v", want, err)
					}
					if failure.Retryable != (failure.Code == "quote.collateral_unavailable") {
						t.Fatalf("%s: retryable = %t", failure.Code, failure.Retryable)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				key := f.a.SigningPublicKey
				if tc.Reports[1] == "valid" {
					key = strings.Repeat("22", 32)
				}
				if len(result.Models) != 1 || result.Models[0].SigningPublicKey != key {
					t.Fatal("expected only the verified replica's signing key")
				}
			})
		}
	}
}

func TestEphemeralSessionKeepsValidCandidates(t *testing.T) {
	cloud := newFakeCloud(t)
	cloud.tee = true
	cloud.badModel = true
	cloud.malformedModel = true
	client, _ := fakeClient(t, cloud, func(o *InferenceOptions) {
		o.E2EE = true
		o.E2EEVersion = E2EEVersion4
		o.ModelKeyMode = "ephemeral"
	})
	session, err := client.inferenceClient.getSession(context.Background(), "canonical/model")
	if err != nil {
		t.Fatal(err)
	}
	if len(session.result.Models) != 1 {
		t.Fatalf("got %d verified candidates", len(session.result.Models))
	}
	if client.inferenceClient.attestationTTL != time.Hour {
		t.Fatal("ephemeral cache must honor the configured lifetime")
	}
}

func TestManualEphemeralKeyMode(t *testing.T) {
	cloud := newFakeCloud(t)
	key := E2EEModelKey{SigningAlgo: Ed25519, PublicKey: cloud.a.SigningPublicKey}
	for _, version := range []E2EEVersion{E2EEVersion3, E2EEVersion4} {
		request, _ := http.NewRequest(http.MethodPost, "https://example.test/v1/chat/completions", bytes.NewBufferString(`{"model":"canonical/model","messages":[]}`))
		prepared, err := PrepareE2EEChatRequestWithVersion(request, key, version, "ephemeral")
		if version == E2EEVersion3 {
			requireCode(t, err, "api.invalid_input")
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if prepared.Request.Header.Get("X-Key-Mode") != "ephemeral" {
			t.Fatal("missing key mode")
		}
	}
}

func TestManualEphemeralECDSAPinAndEndpoints(t *testing.T) {
	payload, err := os.ReadFile("../test-fixtures/ephemeral-model-key.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Vectors []struct {
			Algorithm string
			Key       string `json:"public_key"`
		}
	}
	if err := json.Unmarshal(payload, &fixture); err != nil {
		t.Fatal(err)
	}
	var public string
	for _, vector := range fixture.Vectors {
		if vector.Algorithm == "ecdsa" {
			public = vector.Key
			break
		}
	}
	if public == "" {
		t.Fatal("missing ECDSA vector")
	}
	for _, encoded := range []string{public, "04" + public} {
		key := E2EEModelKey{SigningAlgo: ECDSA, PublicKey: encoded}
		for _, endpoint := range []string{"/v1/chat/completions", "/v1/embeddings", "/v1/messages", "/v1/responses", "/v1/rerank", "/v1/score"} {
			request, _ := http.NewRequest(http.MethodPost, "https://example.test"+endpoint, bytes.NewBufferString(`{"model":"model","messages":[]}`))
			prepared, err := PrepareE2EEV4Request(request, key, "", "ephemeral")
			if endpoint != "/v1/chat/completions" {
				requireCode(t, err, "api.invalid_input")
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			if prepared.Request.Header.Get("X-Model-Pub-Key") != public {
				t.Fatal("noncanonical pin")
			}
		}
	}
}

func TestEphemeralFetchRejectsUnusableResponses(t *testing.T) {
	for _, body := range []string{`null`, `{"model_attestations":null}`, `{"model_attestations":{}}`, `{"model_attestations":[null,{}]}`} {
		t.Run(body, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(body))
			}))
			defer server.Close()
			client, err := NewAttestationClient(ClientOptions{BaseURL: server.URL + "/v1"})
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.FetchModelAttestations(context.Background(), "model", FetchOptions{KeyMode: "ephemeral"})
			requireCode(t, err, "api.invalid_response")
		})
	}
}

func TestEphemeralRecoveryReusesCandidatesAndKeepsGatewayRateLimits(t *testing.T) {
	for _, code := range []string{"stale_model_key", "ephemeral_replica_unavailable", "rate_limit_exceeded", ""} {
		t.Run(code, func(t *testing.T) {
			cloud := newFakeCloud(t)
			cloud.tee = true
			cloud.extraModel = true
			var pins []string
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/chat/completions" {
					cloud.ServeHTTP(w, r)
					return
				}
				pins = append(pins, r.Header.Get("X-Model-Pub-Key"))
				w.Header().Set("Content-Type", "application/json")
				status := 429
				if code == "stale_model_key" {
					status = 409
				}
				w.WriteHeader(status)
				json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": code}})
			})
			client, _ := fakeClient(t, handler, func(o *InferenceOptions) {
				o.E2EE = true
				o.E2EEVersion = E2EEVersion4
				o.ModelKeyMode = "ephemeral"
			})
			first, err := client.inferenceClient.getSession(t.Context(), "canonical/model")
			if err != nil {
				t.Fatal(err)
			}
			expiry := first.expires
			rotates := code == "stale_model_key" || code == "ephemeral_replica_unavailable"
			for attempt := 0; attempt < 3; attempt++ {
				_, err := client.CreateChatCompletion(t.Context(), chatRequest())
				if err == nil {
					t.Fatal("expected refusal")
				}
				expected := int32(1)
				if rotates && attempt == 2 {
					expected = 2
				}
				if cloud.modelReports.Load() != expected || len(pins) != attempt+1 {
					t.Fatal("unexpected reattestation or replay")
				}
				if attempt == 0 && !client.inferenceClient.sessions["canonical/model"].expires.Equal(expiry) {
					t.Fatal("rotation extended expiry")
				}
			}
			if (pins[0] != pins[1]) != rotates {
				t.Fatal("wrong candidate recovery")
			}
			if first.selected.SigningPublicKey != pins[0] {
				t.Fatal("old session mutated")
			}
		})
	}
}
