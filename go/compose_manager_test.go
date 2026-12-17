package nearai

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
)

type managerFixture struct {
	Actions     []ComposeManagerAction
	ActionsHash string `json:"actions_hash"`
}

func loadManagerFixture(t *testing.T) managerFixture {
	t.Helper()
	b, e := os.ReadFile("../test-fixtures/compose-manager/deployment.json")
	if e != nil {
		t.Fatal(e)
	}
	var f managerFixture
	if e = json.Unmarshal(b, &f); e != nil {
		t.Fatal(e)
	}
	return f
}

func TestManagerEvidenceAuthenticatesEverySignedField(t *testing.T) {
	f := loadManagerFixture(t)
	canonical, e := canonicalActions(f.Actions)
	if e != nil || hashText(canonical) != f.ActionsHash {
		t.Fatalf("canonical log mismatch: %s %v", canonical, e)
	}
	a, q, _ := attestationFixture(t, Ed25519)
	managerQuote := q
	managerQuote.ReportData = bytes.Clone(q.ReportData)
	h, _ := hex.DecodeString(f.ActionsHash)
	copy(managerQuote.ReportData, h)
	a.ComposeManagerAttestation = &ComposeManagerAttestation{Actions: f.Actions, ActionsHash: f.ActionsHash, Nonce: a.Nonce, IntelQuote: "bb", EventLog: a.EventLog}
	o := VerificationOptions{QuoteVerifier: func(_ context.Context, raw string) (QuoteVerificationResult, error) {
		if raw == "bb" {
			return managerQuote, nil
		}
		return q, nil
	}}
	verified, e := VerifyModelAttestation(context.Background(), a, ClientBinding{Nonce: a.Nonce}, o)
	if e != nil {
		t.Fatal(e)
	}
	if len(verified.Deployment.ComposeManager.Actions) != 2 {
		t.Fatal("manager evidence missing")
	}
	a.ComposeManagerAttestation.Actions[0]["tag"] = "altered"
	_, e = VerifyModelAttestation(context.Background(), a, ClientBinding{Nonce: a.Nonce}, o)
	requireCode(t, e, "binding.compose_manager_actions_mismatch")
	a.ComposeManagerAttestation.Actions = loadManagerFixture(t).Actions
	a.ComposeManagerAttestation.Nonce = strings.Repeat("aa", 32)
	_, e = VerifyModelAttestation(context.Background(), a, ClientBinding{Nonce: a.Nonce}, o)
	requireCode(t, e, "binding.nonce_mismatch")
	// HTML and Unicode separators must remain exact UTF-8 in the canonical log.
	raw := []byte("[{\"action\":\"x\",\"timestamp\":\"<>&\u2028\u2029\",\"__proto__\":\"signed\",\"10\":\"ten\",\"2\":\"two\"}]")
	var special []ComposeManagerAction
	if e = json.Unmarshal(raw, &special); e != nil {
		t.Fatal(e)
	}
	canonical, e = canonicalActions(special)
	want := []byte("[{\"10\":\"ten\",\"2\":\"two\",\"__proto__\":\"signed\",\"action\":\"x\",\"timestamp\":\"<>&\u2028\u2029\"}]")
	if e != nil || !bytes.Equal(canonical, want) {
		t.Fatalf("canonical=%s %v", canonical, e)
	}
}

func mutateManagerEvidence(manager *VerifiedComposeManagerAttestation, value string) {
	manager.Actions[0]["tag"] = value
	manager.Actions[0]["services"].([]string)[0] = value
	manager.AdvisoryIDs[0] = value
	manager.RuntimeMeasurements.ComposeHash = value
	manager.TCBStatus = value
}

func TestStandaloneManagerEvidenceResultsAreIndependent(t *testing.T) {
	fixture := loadManagerFixture(t)
	a, q, _ := attestationFixture(t, Ed25519)
	managerQuote := q
	managerQuote.AdvisoryIDs = []string{"original-advisory"}
	managerQuote.ReportData = bytes.Clone(q.ReportData)
	hash, _ := hex.DecodeString(fixture.ActionsHash)
	copy(managerQuote.ReportData, hash)
	a.ComposeManagerAttestation = &ComposeManagerAttestation{
		Actions: fixture.Actions, ActionsHash: fixture.ActionsHash,
		Nonce: a.Nonce, IntelQuote: "bb", EventLog: a.EventLog,
	}
	opts := VerificationOptions{QuoteVerifier: func(_ context.Context, raw string) (QuoteVerificationResult, error) {
		if raw == "bb" {
			return managerQuote, nil
		}
		return q, nil
	}}
	result, err := VerifyDirectModelAttestations(context.Background(), FetchedModelAttestations{
		Attestations: []Attestation{a}, ServingAttestation: &a, ClientBinding: ClientBinding{Nonce: a.Nonce},
	}, opts)
	if err != nil {
		t.Fatal(err)
	}
	baseline := cloneAttestation(result.Attestations[0])
	mutateManagerEvidence(result.ServingAttestation.Deployment.ComposeManager, "changed serving result")
	if !reflect.DeepEqual(result.Attestations[0], baseline) {
		t.Error("serving result changed the attestation list")
	}
	selected, err := FindModelAttestationsForSignature(result.Attestations, CompletionSignature{
		Kind: "provider_tee", Signer: result.Attestations[0].Signer,
	})
	if err != nil {
		t.Fatal(err)
	}
	mutateManagerEvidence(selected[0].Deployment.ComposeManager, "changed selected result")
	if !reflect.DeepEqual(result.Attestations[0], baseline) {
		t.Error("selected result changed the input attestation list")
	}
}

func TestDirectManagerEvidenceOnlyComesFromEnvelope(t *testing.T) {
	f := loadManagerFixture(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonce := r.URL.Query().Get("nonce")
		report := map[string]any{"model_name": "test", "request_nonce": nonce, "signing_algo": "ed25519", "signing_address": strings.Repeat("aa", 32), "intel_quote": "bb", "event_log": []any{}, "info": map[string]any{"tcb_info": map[string]any{"app_compose": "{}"}}}
		nested := map[string]any{}
		for k, v := range report {
			nested[k] = v
		}
		nested["compose_manager_attestation"] = ComposeManagerAttestation{Actions: f.Actions, ActionsHash: f.ActionsHash, Nonce: nonce, IntelQuote: "cc", EventLog: json.RawMessage(`[]`)}
		report["all_attestations"] = []any{nested}
		json.NewEncoder(w).Encode(report)
	}))
	defer server.Close()
	client, e := NewDirectAttestationClient(ClientOptions{BaseURL: server.URL})
	if e != nil {
		t.Fatal(e)
	}
	result, e := client.FetchModelAttestations(context.Background(), FetchOptions{})
	if e != nil {
		t.Fatal(e)
	}
	if result.ServingAttestation.ComposeManagerAttestation != nil || result.Attestations[0].ComposeManagerAttestation != nil {
		t.Fatal("nested evidence was promoted")
	}
}

func TestDirectDiscardsMalformedNestedManagerEvidenceBeforeDecoding(t *testing.T) {
	f := loadManagerFixture(t)
	for name, nestedManager := range map[string]any{
		"future action field": map[string]any{"actions": []any{map[string]any{"action": "future", "timestamp": "now", "version": 2}}},
		"wrong type":          "future format",
		"missing fields":      map[string]any{},
	} {
		for _, envelope := range []string{"absent", "valid", "invalid"} {
			t.Run(name+"/"+envelope, func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					nonce := r.URL.Query().Get("nonce")
					report := map[string]any{"model_name": "test", "request_nonce": nonce, "signing_algo": "ed25519", "signing_address": strings.Repeat("aa", 32), "intel_quote": "bb", "event_log": []any{}, "info": map[string]any{"tcb_info": map[string]any{"app_compose": "{}"}}}
					nested := maps.Clone(report)
					nested["compose_manager_attestation"] = nestedManager
					other := maps.Clone(nested)
					other["signing_address"] = strings.Repeat("dd", 32)
					report["all_attestations"] = []any{nested, other}
					if envelope == "valid" {
						report["compose_manager_attestation"] = ComposeManagerAttestation{Actions: f.Actions, ActionsHash: f.ActionsHash, Nonce: nonce, IntelQuote: "cc", EventLog: json.RawMessage(`[]`)}
					} else if envelope == "invalid" {
						report["compose_manager_attestation"] = nestedManager
					}
					json.NewEncoder(w).Encode(report)
				}))
				defer server.Close()
				client, err := NewDirectAttestationClient(ClientOptions{BaseURL: server.URL})
				if err != nil {
					t.Fatal(err)
				}
				result, err := client.FetchModelAttestations(context.Background(), FetchOptions{})
				if envelope == "invalid" {
					requireCode(t, err, "api.invalid_response")
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if len(result.Attestations) != 2 || result.Attestations[1].ComposeManagerAttestation != nil {
					t.Fatal("non-serving evidence was retained")
				}
				manager := result.ServingAttestation.ComposeManagerAttestation
				if envelope == "valid" {
					if manager == nil || !reflect.DeepEqual(manager.Actions, f.Actions) || result.Attestations[0].ComposeManagerAttestation != manager {
						t.Fatal("envelope manager evidence was not preserved")
					}
				} else if manager != nil || result.Attestations[0].ComposeManagerAttestation != nil {
					t.Fatal("nested evidence was promoted")
				}
			})
		}
	}
}

type localFixtureQuote struct{ result QuoteVerificationResult }

func (q localFixtureQuote) localQuote(context.Context, string) (QuoteVerificationResult, error) {
	return q.result, nil
}

func TestManagerCollateralRequiresManagerReport(t *testing.T) {
	model, quote, _ := attestationFixture(t, Ed25519)
	cpu := localFixtureQuote{quote}
	collateral := &ModelCollateral{CPU: cpu, ComposeManager: cpu}
	_, err := VerifyModelAttestation(t.Context(), model, ClientBinding{Nonce: model.Nonce}, VerificationOptions{Collateral: collateral})
	requireCode(t, err, "input.invalid")
}

func TestLocalManagerUsesItsOwnQuoteCollateral(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	http.DefaultTransport = gpuTestTransport(func(*http.Request) (*http.Response, error) {
		t.Error("unexpected request with caller-supplied collateral")
		return nil, context.Canceled
	})
	f := loadManagerFixture(t)
	a, model, _ := attestationFixture(t, Ed25519)
	a.ComposeManagerAttestation = &ComposeManagerAttestation{Actions: f.Actions, ActionsHash: f.ActionsHash, Nonce: a.Nonce, IntelQuote: "bb", EventLog: a.EventLog}
	binding := ClientBinding{Nonce: a.Nonce}
	collateral := ModelCollateral{CPU: localFixtureQuote{model}}
	_, conflict := VerifyModelAttestation(t.Context(), a, binding, VerificationOptions{Collateral: &collateral, QuoteVerifier: collateral.CPU.localQuote})
	requireCode(t, conflict, "input.invalid")
	verify := func() (VerifiedAttestation, error) {
		return VerifyModelAttestation(context.Background(), a, binding, VerificationOptions{Collateral: &collateral})
	}
	result, err := verify()
	if err != nil || result.Deployment.ComposeManager != nil || result.Report.ComposeManagerAttestation != a.ComposeManagerAttestation {
		t.Fatalf("skipped manager: %v", err)
	}
	manager := model
	manager.ReportData = bytes.Clone(model.ReportData)
	actionsHash, err := hex.DecodeString(f.ActionsHash)
	if err != nil {
		t.Fatal(err)
	}
	copy(manager.ReportData, actionsHash)
	collateral.ComposeManager = localFixtureQuote{manager}
	result, err = verify()
	if err != nil || result.Deployment.ComposeManager == nil {
		t.Fatalf("verified manager: %v", err)
	}
	collateral.ComposeManager = collateral.CPU
	_, err = verify()
	if err == nil {
		t.Fatal("accepted model quote as manager evidence")
	}
}
