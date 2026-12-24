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
	"strconv"
	"strings"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/root"
)

type managerFixture struct {
	Compose     string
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

func TestRejectUnpinnedManagerImageBeforeAnyRequest(t *testing.T) {
	for _, suffix := range []string{":latest", "@sha256:abcd", ":bad tag@sha256:" + strings.Repeat("aa", 32)} {
		t.Run(suffix, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.Error("unexpected network request")
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer server.Close()
			fixture := loadManagerFixture(t)
			for _, action := range fixture.Actions {
				if action["action"] == "compose_manager_started" {
					action["image"] = "nearaidev/compose-manager-launcher" + suffix
				}
			}
			policy := ImageProvenancePolicy{Repository: "nearai/compose-manager", Workflow: ".github/workflows/build.yml"}
			err := VerifyComposeManagerDeploymentImageProvenance(
				context.Background(),
				MeasuredDeployment{ComposeManager: &VerifiedComposeManagerAttestation{Actions: fixture.Actions}},
				map[string]ImageProvenancePolicy{"nearaidev/compose-manager-launcher": policy},
				ComposeManagerDeploymentImageProvenanceOptions{
					ComposeManagerImagePolicy: ComposeManagerImagePolicy{
						ImageRepository: "nearaidev/compose-manager-launcher",
						Build:           policy,
					},
					ProvenanceOptions: ProvenanceOptions{GitHubAPIURL: server.URL, GitHubToken: "test-github-token"},
				},
			)
			requireCode(t, err, "provenance.deployment_images_invalid")
		})
	}
}

func TestManagerEvidenceAuthenticatesEverySignedField(t *testing.T) {
	f := loadManagerFixture(t)
	canonical, e := canonicalActions(f.Actions)
	if e != nil || hashText(canonical) != f.ActionsHash {
		t.Fatalf("canonical log mismatch: %s %v", canonical, e)
	}
	a, q, _ := attestationFixture(t, Ed25519)
	q.BootMeasurements = goldenBootMeasurements()
	managerQuote := q
	managerQuote.ReportData = bytes.Clone(q.ReportData)
	h, _ := hex.DecodeString(f.ActionsHash)
	copy(managerQuote.ReportData, h)
	a.ComposeManagerAttestation = &ComposeManagerAttestation{Actions: f.Actions, ActionsHash: f.ActionsHash, Nonce: a.Nonce, IntelQuote: "bb", EventLog: a.EventLog}
	var o VerificationOptions
	o.CPU.Intel = func(_ context.Context, raw string) (QuoteVerificationResult, error) {
		if raw == "bb" {
			return managerQuote, nil
		}
		return q, nil
	}
	verified, e := VerifyModelAttestation(context.Background(), a, ClientBinding{Nonce: a.Nonce}, o)
	if e != nil {
		t.Fatal(e)
	}
	if len(verified.Deployment.ComposeManager.Actions) != 2 {
		t.Fatal("manager evidence missing")
	}
	managerQuote.BootMeasurements = goldenBootMeasurements()
	for _, register := range [][]byte{managerQuote.BootMeasurements.MRTD, managerQuote.BootMeasurements.RTMR0, managerQuote.BootMeasurements.RTMR1, managerQuote.BootMeasurements.RTMR2} {
		register[0] ^= 1
		_, err := VerifyModelAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, o)
		requireCode(t, err, "binding.compose_manager_boot_mismatch")
		register[0] ^= 1
	}
	// The model omits these events. A present event must differ even when empty.
	for _, name := range []string{"app-id", "mr-kms", "os-image-hash"} {
		for _, value := range []string{"aa", ""} {
			a.ComposeManagerAttestation.EventLog, managerQuote.RTMR3 = runtimeLog(t, runtimeEvent{name, value}, runtimeEvent{"system-ready", ""})
			_, err := VerifyModelAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, o)
			requireCode(t, err, "binding.compose_manager_boot_mismatch")
		}
	}
	// Both sides report an empty payload, with and without the hex prefix.
	a.EventLog, q.RTMR3 = runtimeLog(t, runtimeEvent{"mr-kms", ""}, runtimeEvent{"system-ready", ""})
	a.ComposeManagerAttestation.EventLog, managerQuote.RTMR3 = runtimeLog(t, runtimeEvent{"mr-kms", "0x"}, runtimeEvent{"system-ready", ""})
	if _, err := VerifyModelAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, o); err != nil {
		t.Fatal(err)
	}
	a.EventLog, q.RTMR3 = runtimeLog(t, runtimeEvent{"system-ready", ""})
	a.ComposeManagerAttestation.EventLog, managerQuote.RTMR3 = a.EventLog, q.RTMR3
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
	var opts VerificationOptions
	opts.CPU.Intel = func(_ context.Context, raw string) (QuoteVerificationResult, error) {
		if raw == "bb" {
			return managerQuote, nil
		}
		return q, nil
	}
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

func TestComposeManagerImagePolicyAndProxy(t *testing.T) {
	f := loadManagerFixture(t)
	bundle, e := os.ReadFile("../test-fixtures/provenance/compose-manager-launcher.bundle.json")
	if e != nil {
		t.Fatal(e)
	}
	rootJSON, e := os.ReadFile("../test-fixtures/provenance/trusted-root.json")
	if e != nil {
		t.Fatal(e)
	}
	trusted, e := root.NewTrustedRootFromJSON(rootJSON)
	if e != nil {
		t.Fatal(e)
	}
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Authorization") != "" {
			t.Error("GitHub token leaked to proxy")
		}
		if strings.Contains(r.URL.Path, "/contents/") {
			if r.URL.Query().Get("ref") != strings.Repeat("12", 20) {
				t.Error(r.URL)
			}
			w.Write([]byte(f.Compose))
		} else {
			json.NewEncoder(w).Encode(map[string]any{"attestations": []any{map[string]any{"bundle": json.RawMessage(bundle)}}})
		}
	}))
	defer server.Close()
	policy := ImageProvenancePolicy{Repository: "nearai/compose-manager", Workflow: ".github/workflows/build.yml"}
	options := ComposeManagerDeploymentImageProvenanceOptions{ProvenanceOptions: ProvenanceOptions{TrustedRoot: trusted, GitHubAPIURL: server.URL + "/proxy", GitHubToken: "never-forward"}, ComposeManagerImagePolicy: ComposeManagerImagePolicy{ImageRepository: "nearaidev/compose-manager-launcher", Build: policy}}
	policies := map[string]ImageProvenancePolicy{"nearaidev/compose-manager-launcher": policy}
	deployment := MeasuredDeployment{ComposeManager: &VerifiedComposeManagerAttestation{Actions: f.Actions}}
	if e = VerifyComposeManagerDeploymentImageProvenance(context.Background(), deployment, policies, options); e != nil {
		t.Fatal(e)
	}
	if calls != 3 {
		t.Fatal(calls)
	}
	calls = 0
	e = VerifyComposeManagerDeploymentImageProvenance(context.Background(), deployment, nil, options)
	requireCode(t, e, "provenance.deployment_images_invalid")
	if calls != 0 {
		t.Fatal(calls)
	}
	for _, image := range []any{nil, "other/manager@sha256:" + strings.Repeat("aa", 32)} {
		f.Actions[1]["image"] = image
		calls = 0
		e = VerifyComposeManagerDeploymentImageProvenance(context.Background(), deployment, policies, options)
		requireCode(t, e, "provenance.compose_manager_deployment_invalid")
		if calls != 0 {
			t.Fatal(calls)
		}
	}
	f.Actions[1]["image"] = "nearaidev/compose-manager-launcher@sha256:" + strings.Repeat("bb", 32)
	e = VerifyComposeManagerDeploymentImageProvenance(context.Background(), deployment, policies, options)
	requireCode(t, e, "provenance.verification_failed")
	f.Actions = loadManagerFixture(t).Actions
	deployment.ComposeManager.Actions = f.Actions
	f.Actions[0]["services"] = []string{"missing"}
	e = VerifyComposeManagerDeploymentImageProvenance(context.Background(), deployment, policies, options)
	requireCode(t, e, "provenance.deployment_images_invalid")
	f.Actions[0]["services"] = []string{"model"}
	f.Compose += "  unselected:\n    image: ${IGNORED}\n"
	f.Actions[0]["file_sha256"] = hashText([]byte(f.Compose))
	if e = VerifyComposeManagerDeploymentImageProvenance(context.Background(), deployment, policies, options); e != nil {
		t.Fatal(e)
	}
	f.Compose += " "
	e = VerifyComposeManagerDeploymentImageProvenance(context.Background(), deployment, policies, options)
	requireCode(t, e, "provenance.compose_file_hash_mismatch")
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

func TestComposeFileSizeBoundPrecedesHashAndParsing(t *testing.T) {
	for _, chunked := range []bool{false, true} {
		t.Run(strconv.FormatBool(chunked), func(t *testing.T) {
			fixture := loadManagerFixture(t)
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if chunked {
					w.(http.Flusher).Flush()
				} else {
					w.Header().Set("Content-Length", strconv.Itoa(maxComposeFileBytes+1))
				}
				_, _ = w.Write(bytes.Repeat([]byte("x"), maxComposeFileBytes+1))
			}))
			defer server.Close()
			policy := ImageProvenancePolicy{Repository: "nearai/compose-manager", Workflow: ".github/workflows/build.yml"}
			options := ComposeManagerDeploymentImageProvenanceOptions{ProvenanceOptions: ProvenanceOptions{GitHubAPIURL: server.URL}, ComposeManagerImagePolicy: ComposeManagerImagePolicy{ImageRepository: "nearaidev/compose-manager-launcher", Build: policy}}
			err := VerifyComposeManagerDeploymentImageProvenance(context.Background(), MeasuredDeployment{ComposeManager: &VerifiedComposeManagerAttestation{Actions: fixture.Actions}}, map[string]ImageProvenancePolicy{"nearaidev/compose-manager-launcher": policy}, options)
			requireCode(t, err, "provenance.compose_manager_deployment_invalid")
			if err.(*Error).Details["reason"] != "compose_file_too_large" {
				t.Fatal(err)
			}
			if calls != 1 {
				t.Fatalf("image proof fetched after oversized file: %d", calls)
			}
		})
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
