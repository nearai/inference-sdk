package nearai

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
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
	o.DeploymentVerifier = func(_ context.Context, deployment MeasuredDeployment) error {
		if deployment.ComposeManager == nil || !reflect.DeepEqual(deployment.ComposeManager.Actions, f.Actions) {
			t.Fatal("deployment verifier did not receive the authenticated manager actions")
		}
		return nil
	}
	verified, e := VerifyModelAttestation(context.Background(), a, ClientBinding{Nonce: a.Nonce}, o)
	if e != nil {
		t.Fatal(e)
	}
	if verified.DeploymentProvenance != "verified" || !reflect.DeepEqual(verified.Deployment.ComposeManager.Actions, f.Actions) {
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
	verified, err := VerifyModelAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, opts)
	if err != nil {
		t.Fatal(err)
	}
	baseline := cloneAttestation(verified)
	selected, err := FindModelAttestationsForSignature([]VerifiedAttestation{verified}, CompletionSignature{
		Kind: "provider_tee", Signer: verified.Signer,
	})
	if err != nil {
		t.Fatal(err)
	}
	mutateManagerEvidence(selected[0].Deployment.ComposeManager, "changed selected result")
	if !reflect.DeepEqual(verified, baseline) {
		t.Error("selected result changed the input attestation list")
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
