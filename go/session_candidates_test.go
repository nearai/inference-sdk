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
	"testing"
	"testing/synctest"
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
	client, err := newCloudAPI(ClientOptions{APIKey: "test", BaseURL: server.URL + "/v1"})
	if err != nil {
		t.Fatal(err)
	}

	fetched, err := client.fetchModelAttestations(ctx, model, ModelAttestationFetchOptions{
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
	options := ModelVerificationOptions{CPU: CPUVerifiers{Intel: fakeQuote}}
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
	requireCode(t, err, "binding.model_public_key_mismatch")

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
	requireCode(t, err, "binding.model_public_key_mismatch")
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
		if s.selected == nil {
			t.Fatal("missing selected report")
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
	if got := selectModelAttestation(s, options, noRandom); got == nil || got.Signer != s.result.Models[0].Signer {
		t.Fatal("default selection changed")
	}
	options.ModelKeyMode = "ephemeral"
	s.result.Models = s.result.Models[:1]
	if got := selectModelAttestation(s, options, noRandom); got == nil || got.Signer != s.result.Models[0].Signer {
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
			Key       string  `json:"public_key"`
			TLS       *string `json:"tls_fingerprint"`
			Report    string  `json:"report_data"`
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
		var tls []byte
		if vector.TLS != nil {
			tls, err = hex.DecodeString(*vector.TLS)
			if err != nil {
				t.Fatal(err)
			}
		}

		digest := ephemeralModelBinding(key, vector.Model, vector.Algorithm, tls)
		if hex.EncodeToString(digest[:])+fixture.Nonce != vector.Report {
			t.Fatal("shared binding mismatch")
		}
		if digest == ephemeralModelBinding(key, "other-model", vector.Algorithm, tls) {
			t.Fatal("model not bound")
		}
		if tls != nil && digest == ephemeralModelBinding(key, vector.Model, vector.Algorithm) {
			t.Fatal("TLS not bound")
		}
	}
}

func TestEphemeralSessionKeepsValidCandidates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cloud := newFakeCloud(t)
		cloud.tee, cloud.badModel, cloud.malformedModel = true, true, true
		options := cloud.options()
		options.E2EE, options.ModelKeyMode = true, "ephemeral"
		client, err := NewInferenceClient(options)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		verify := func(reports int32) {
			t.Helper()
			result, err := client.VerifyDeployment(t.Context(), "canonical/model")
			if err != nil || len(result.Models) != 1 || result.Models[0].Signer != cloud.a.Signer || cloud.modelReports.Load() != reports {
				t.Fatalf("verified %d models after %d report requests: %v", len(result.Models), cloud.modelReports.Load(), err)
			}
		}
		verify(1)
		time.Sleep(time.Hour - time.Millisecond)
		verify(1)
		time.Sleep(time.Millisecond)
		verify(2)
	})
}

func TestEphemeralSessionReturnsFirstErrorWhenAllReplicasFail(t *testing.T) {
	cloud := newFakeCloud(t)
	cloud.tee, cloud.extraModel = true, true
	first := errors.New("first quote rejected")
	checked := 0
	client, _ := fakeClient(t, cloud, func(o *InferenceOptions) {
		o.E2EE = true
		o.E2EEVersion = E2EEVersion4
		o.ModelKeyMode = "ephemeral"
		o.ModelVerification.CPU.Intel = func(context.Context, string) (QuoteVerificationResult, error) {
			checked++
			if checked == 1 {
				return QuoteVerificationResult{}, first
			}
			return QuoteVerificationResult{}, errors.New("second quote rejected")
		}
	})
	_, err := client.VerifyDeployment(t.Context(), "canonical/model")
	requireCode(t, err, "quote.verification_failed")
	if checked != 2 || !errors.Is(err, first) {
		t.Fatalf("expected first rejection after both checks, got %d checks and %v", checked, err)
	}
	partial := err.(*Error).PartialResult
	if partial == nil || len(partial.Models) != 0 {
		t.Fatal("expected partial evidence without any verified models")
	}
}

func TestEphemeralSessionSkipsRejectedDeployments(t *testing.T) {
	f := newFakeCloud(t)
	f.tee, f.sharedModel = true, true
	client, _ := fakeClient(t, f, func(o *InferenceOptions) {
		o.E2EE = true
		o.E2EEVersion = E2EEVersion4
		o.ModelKeyMode = "ephemeral"
		o.ModelVerification.Policy.Deployment = func(_ context.Context, _ string, d MeasuredDeployment) error {
			if d.AppCompose == f.a.AppCompose {
				return errors.New("unapproved deployment")
			}
			return nil
		}
	})
	result, err := client.VerifyDeployment(t.Context(), "canonical/model")
	if err != nil || len(result.Models) != 1 || result.Models[0].Deployment.AppCompose == f.a.AppCompose {
		t.Fatalf("expected only the accepted deployment, got %d reports, error %v", len(result.Models), err)
	}
}

func TestManualEphemeralKeyMode(t *testing.T) {
	cloud := newFakeCloud(t)
	key := ModelKey{SigningAlgo: Ed25519, PublicKey: cloud.a.SigningPublicKey}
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
		key := ModelKey{SigningAlgo: ECDSA, PublicKey: encoded}
		for _, endpoint := range []string{"/v1/chat/completions", "/v1/embeddings", "/v1/messages", "/v1/responses", "/v1/completions", "/v1/images/generations"} {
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
			client, err := newCloudAPI(ClientOptions{BaseURL: server.URL + "/v1"})
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.fetchModelAttestations(context.Background(), "model", ModelAttestationFetchOptions{KeyMode: "ephemeral"})
			requireCode(t, err, "api.invalid_response")
		})
	}
}

func TestEphemeralRecoveryReusesCandidatesAndKeepsGatewayRateLimits(t *testing.T) {
	raw, err := os.ReadFile("../test-fixtures/ephemeral-model-key.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct {
		Recovery []struct {
			Name, Body string
			Status     int
			Rotate     bool
		}
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases.Recovery {
		t.Run(tc.Name, func(t *testing.T) {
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
				w.WriteHeader(tc.Status)
				w.Write([]byte(tc.Body))
			})
			client, _ := fakeClient(t, handler, func(o *InferenceOptions) {
				o.E2EE = true
				o.E2EEVersion = E2EEVersion4
				o.ModelKeyMode = "ephemeral"
			})
			first, err := client.inference.sessionForRequest(t.Context(), "canonical/model", chatEndpoint)
			if err != nil {
				t.Fatal(err)
			}
			expiry := first.expires
			rotates := tc.Rotate
			for attempt := 0; attempt < 3; attempt++ {
				_, err := client.Chat.Completions.New(t.Context(), typedChatRequest())
				requireInferenceHTTPStatus(t, err, tc.Status)
				expected := int32(1)
				if rotates && attempt == 2 {
					expected = 2
				}
				if cloud.modelReports.Load() != expected || len(pins) != attempt+1 {
					t.Fatal("unexpected reattestation or replay")
				}
				if attempt == 0 && !client.inference.sessions["canonical/model"].expires.Equal(expiry) {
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
