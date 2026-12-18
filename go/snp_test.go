package nearai

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func customSNPFixture(t *testing.T) (Attestation, SNPReportVerificationResult) {
	t.Helper()
	raw := readSNPFixture(t, "../test-fixtures/custom-snp.scale")
	a := Attestation{
		DstackAttestation: hex.EncodeToString(raw),
		AppCompose:        "{}",
		Signer:            SigningIdentity{ECDSA, strings.Repeat("22", 20)},
		Nonce:             strings.Repeat("11", 32),
	}
	report, _ := hex.DecodeString(a.Signer.SigningAddress + strings.Repeat("00", 12) + a.Nonce)
	host, _ := hex.DecodeString("6d00cf01d35d97b0f842f5332daa76e58b4ecb353b85be06935ed204db5d9ad6")
	return a, SNPReportVerificationResult{
		ReportData:  report,
		HostData:    host,
		Measurement: bytes.Repeat([]byte{0x42}, 48),
	}
}

func TestCustomAMDCPUVerifierReplacesBuiltIn(t *testing.T) {
	rejectKDSRequests(t)
	a, result := customSNPFixture(t)
	binding := ClientBinding{Nonce: a.Nonce}
	// The synthetic three-byte report cannot be processed by the Turin verifier.
	_, err := VerifyModelAttestation(t.Context(), a, binding, VerificationOptions{})
	requireCode(t, err, "quote.verification_failed")
	_, err = ParseModelCPUCollateralParams(t.Context(), a)
	requireCode(t, err, "quote.verification_failed")

	manager, quote, _ := attestationFixture(t, Ed25519)
	actions := sha256.Sum256([]byte("[]"))
	compose := sha256.Sum256([]byte(a.AppCompose))
	copy(quote.MRConfigID[1:], compose[:])
	quote.ReportData = append(actions[:], result.ReportData[32:]...)
	a.ComposeManagerAttestation = &ComposeManagerAttestation{
		Nonce: a.Nonce, IntelQuote: "manager", EventLog: manager.EventLog, ActionsHash: hex.EncodeToString(actions[:]),
	}
	var opts VerificationOptions
	var intel, amd int
	opts.CPU.Intel = func(_ context.Context, raw string) (QuoteVerificationResult, error) {
		intel++
		if raw != "manager" {
			t.Fatalf("unexpected Intel quote %q", raw)
		}
		return quote, nil
	}
	opts.CPU.AMD = func(_ context.Context, evidence SNPReportEvidence) (SNPReportVerificationResult, error) {
		amd++
		want := SNPReportEvidence{Report: []byte{1, 2, 3}, CertChain: [][]byte{{0xaa, 0xbb}, {0xcc}}}
		if !reflect.DeepEqual(evidence, want) {
			t.Fatalf("unexpected SNP evidence: %+v", evidence)
		}
		return result, nil
	}
	for _, verify := range []func(context.Context, Attestation, ClientBinding, VerificationOptions) (VerifiedAttestation, error){
		VerifyModelAttestation, VerifyDirectModelAttestation,
	} {
		verified, err := verify(t.Context(), a, binding, opts)
		if err != nil {
			t.Fatal(err)
		}
		if verified.TCBStatus != "UpToDate" || verified.Deployment.ComposeManager == nil ||
			verified.Deployment.RuntimeMeasurements.SNPLaunchMeasurement != strings.Repeat("42", 48) {
			t.Fatal("missing verified SNP deployment or Compose Manager")
		}
	}
	if intel != 2 || amd != 2 {
		t.Fatalf("got %d Intel and %d AMD calls", intel, amd)
	}
}

func TestCustomAMDCPUVerifierPreservesChecks(t *testing.T) {
	rejectKDSRequests(t)
	a, result := customSNPFixture(t)
	binding := ClientBinding{Nonce: a.Nonce}
	var opts VerificationOptions
	var callbackErr error
	opts.CPU.AMD = func(context.Context, SNPReportEvidence) (SNPReportVerificationResult, error) {
		return result, callbackErr
	}
	verify := func() error {
		_, err := VerifyModelAttestation(t.Context(), a, binding, opts)
		return err
	}
	callbackErr = &Error{Code: "quote.collateral_unavailable", Retryable: true}
	if err := verify(); err != callbackErr {
		t.Fatalf("changed AMD verifier error: %v", err)
	}
	callbackErr = errors.New("untrusted report")
	err := verify()
	requireCode(t, err, "quote.verification_failed")
	if !errors.Is(err, callbackErr) {
		t.Fatal("missing verifier error cause")
	}
	callbackErr = nil
	for _, field := range []*[]byte{&result.ReportData, &result.HostData, &result.Measurement} {
		original := *field
		*field = original[1:]
		requireCode(t, verify(), "quote.invalid_result")
		*field = original
	}
	result.ReportData[0] ^= 1
	requireCode(t, verify(), "binding.report_data_mismatch")
	result.ReportData[0] ^= 1
	result.HostData[0] ^= 1
	requireCode(t, verify(), "quote.verification_failed")
	result.HostData[0] ^= 1
	opts.Policy.AcceptedTCBStatuses = []string{"OutOfDate"}
	requireCode(t, verify(), "policy.tcb_status_not_allowed")
	opts.Policy.AcceptedTCBStatuses = nil
	opts.DeploymentVerifier = func(context.Context, MeasuredDeployment) error { return errors.New("untrusted image") }
	requireCode(t, verify(), "provenance.verification_failed")
}

func TestAMDCPUVerifierKDSBaseURLAndCache(t *testing.T) {
	const dir = "../rs/src/dstack/fixtures/"
	load := func(path string) SNPReportEvidence {
		raw := readSNPFixture(t, path)
		proof, err := prepareModel(t.Context(), Attestation{DstackAttestation: hex.EncodeToString(raw)})
		if err != nil {
			t.Fatal(err)
		}
		return SNPReportEvidence(proof.SNPReport)
	}
	detached := load(dir + "turin.scale")
	embedded := load("../test-fixtures/turin-with-chain.scale")
	const base = "https://kds.example/proxy/%3F%23/amd"
	const prefix = "/vcek/v1/Turin/"
	chip := hex.EncodeToString(detached.Report[0x1a0:0x1a8])
	crl := readSNPFixture(t, dir+"turin.crl")
	bodies := map[string][]byte{
		base + prefix + "crl":        crl,
		base + prefix + "cert_chain": readSNPFixture(t, "../rs/src/snp/turin-ask.der"),
		base + prefix + chip + "?fmcSPL=1&blSPL=3&teeSPL=3&snpSPL=8&ucodeSPL=118": readSNPFixture(t, dir+"turin-vcek.pem"),
		amdKDSAPIURL + prefix + "crl": crl,
	}
	var calls atomic.Int32
	previous := amdKDS.client.Transport
	t.Cleanup(func() { amdKDS.client.Transport = previous })
	amdKDS.client.Transport = gpuTestTransport(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		data, ok := bodies[req.URL.String()]
		if !ok {
			t.Errorf("unexpected KDS URL %s", req.URL)
			return nil, context.Canceled
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data))}, nil
	})
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.Unix(1797292800, 0))) // Signed fixture validity window.
		t.Cleanup(func() {
			for url := range bodies {
				if entry, ok := amdKDS.cache.peek(url); ok {
					amdKDS.cache.evict(entry)
				}
			}
		})
		for _, url := range []string{base + "/", base} {
			claims, err := CreateDefaultAMDCPUVerifier(url)(t.Context(), detached)
			if err != nil || !bytes.Equal(claims.ReportData, detached.Report[0x50:0x90]) || calls.Load() != 3 {
				t.Fatalf("KDS %s: %v, %d requests", url, err, calls.Load())
			}
		}
		// Cached collateral must never substitute for authenticating each report.
		detached.Report[0x50] ^= 1
		_, err := CreateDefaultAMDCPUVerifier(base)(t.Context(), detached)
		requireCode(t, err, "quote.verification_failed")
		if _, err := CreateDefaultAMDCPUVerifier()(t.Context(), embedded); err != nil || calls.Load() != 4 {
			t.Fatalf("default KDS: %v, %d requests", err, calls.Load())
		}
	})
}
