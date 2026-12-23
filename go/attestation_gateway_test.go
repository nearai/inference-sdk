package nearai

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestGatewayBootMeasurements(t *testing.T) {
	raw, err := os.ReadFile("../test-fixtures/boot-events.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name      string
		Duplicate bool
		RTMR3     string
		Events    json.RawMessage
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			a, q, _ := attestationFixture(t, Ed25519)
			a.EventLog = tc.Events
			var err error
			q.RTMR3, err = hex.DecodeString(tc.RTMR3)
			if err != nil {
				t.Fatal(err)
			}
			result, err := VerifyGatewayAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, GatewayVerificationOptions{CPU: CPUVerifiers{Intel: fixedQuote(q)}})
			if tc.Duplicate {
				requireCode(t, err, "measurement.event_log_invalid")
				if err.(*Error).Details["reason"] != "duplicate_boot_measurement" {
					t.Fatalf("unexpected duplicate measurement error: %#v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			m := result.Deployment.RuntimeMeasurements
			if m.AppID != strings.Repeat("11", 20) || m.MRKMS != strings.Repeat("22", 32) {
				t.Fatalf("unexpected boot measurements: %+v", m)
			}
		})
	}
}

func TestGatewayRuntimeLog(t *testing.T) {
	a, q, _ := attestationFixture(t, Ed25519)
	verify := func() error {
		_, err := VerifyGatewayAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, GatewayVerificationOptions{CPU: CPUVerifiers{Intel: fixedQuote(q)}})
		return err
	}
	ready := runtimeEvent{"system-ready", ""}
	hash := sha256.Sum256([]byte(a.AppCompose))
	compose := runtimeEvent{"compose-hash", strings.ToUpper(hex.EncodeToString(hash[:]))}
	a.EventLog, q.RTMR3 = runtimeLog(t, compose, ready)
	if err := verify(); err != nil {
		t.Fatal(err)
	}
	a.EventLog, q.RTMR3 = runtimeLog(t, runtimeEvent{"compose-hash", strings.Repeat("11", 32)}, ready)
	requireCode(t, verify(), "measurement.app_compose_mrconfigid_mismatch")
}

func TestGatewayAttestationTLSBinding(t *testing.T) {
	a, q, _ := attestationFixture(t, Ed25519)
	o := GatewayVerificationOptions{}
	fp := bytes.Repeat([]byte{1}, 32)
	key, _ := unhex(a.Signer.SigningAddress)
	binding := sha256.Sum256(append(key, fp...))
	copy(q.ReportData, binding[:])
	a.SPKIFingerprint = "0x" + hex.EncodeToString(fp)
	o.CPU.Intel = fixedQuote(q)
	v, err := VerifyGatewayAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce, SPKIFingerprint: a.SPKIFingerprint}, o)
	if err != nil || v.SPKIFingerprint != hex.EncodeToString(fp) || !reflect.DeepEqual(v.Report, a) {
		t.Fatalf("unexpected Gateway result: %+v, %v", v, err)
	}
	_, err = VerifyGatewayAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, o)
	requireCode(t, err, "binding.spki_fingerprint_required")
	_, err = VerifyGatewayAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce, SPKIFingerprint: "aa"}, o)
	requireCode(t, err, "input.invalid")
	_, e := VerifyGatewayAttestation(context.Background(), a, ClientBinding{Nonce: a.Nonce, SPKIFingerprint: strings.Repeat("22", 32)}, o)
	requireCode(t, e, "binding.spki_fingerprint_mismatch")
}

func TestGatewayTCBPolicyDetails(t *testing.T) {
	for _, tc := range []struct {
		actual   string
		accepted []string
	}{
		{"OutOfDate", []string{"UpToDate"}},
		{"UpToDate", []string{}},
	} {
		t.Run(tc.actual, func(t *testing.T) {
			a, q, _ := attestationFixture(t, Ed25519)
			q.TCBStatus, q.AdvisoryIDs = tc.actual, []string{"example-advisory"}
			_, err := VerifyGatewayAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, GatewayVerificationOptions{
				CPU: CPUVerifiers{Intel: fixedQuote(q)}, Policy: GatewayVerificationPolicy{AcceptedTCBStatuses: tc.accepted},
			})
			var sdk *Error
			want := map[string]any{"actual": tc.actual, "accepted": tc.accepted, "advisoryIds": q.AdvisoryIDs}
			if !errors.As(err, &sdk) || sdk.Code != "policy.tcb_status_not_allowed" || !reflect.DeepEqual(sdk.Details, want) {
				t.Fatalf("unexpected TCB rejection: %#v", err)
			}
		})
	}
}

func TestConflictingGatewayClaimPrecedesTLSAndEventReplay(t *testing.T) {
	a, q, _ := attestationFixture(t, Ed25519)
	a.EventLog = []byte(`"["`)
	a.SPKIFingerprint = strings.Repeat("33", 32)
	a.ReportedQuoteData = hex.EncodeToString(q.ReportData)
	q.ReportData[63] ^= 1
	_, err := VerifyGatewayAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, GatewayVerificationOptions{CPU: CPUVerifiers{Intel: fixedQuote(q)}})
	var sdk *Error
	if !errors.As(err, &sdk) || sdk.Code != "binding.report_data_mismatch" || sdk.Details["source"] != "reportedQuoteData" {
		t.Fatalf("unexpected binding error: %#v", err)
	}
}
