package nearai

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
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
			result, err := VerifyGatewayAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, VerificationOptions{CPU: CPUVerifiers{Intel: fixedQuote(q)}})
			if tc.Duplicate {
				requireCode(t, err, "measurement.event_log_invalid")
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
		_, err := VerifyGatewayAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, VerificationOptions{CPU: CPUVerifiers{Intel: fixedQuote(q)}})
		return err
	}
	ready := runtimeEvent{"system-ready", ""}
	hash := sha256.Sum256([]byte(a.AppCompose))
	compose := runtimeEvent{"compose-hash", strings.ToUpper(hex.EncodeToString(hash[:]))}
	a.EventLog, q.RTMR3 = runtimeLog(t, compose, ready)
	if err := verify(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		events []runtimeEvent
		reason string
	}{
		{nil, "no_events"},
		{[]runtimeEvent{compose}, "missing_system_ready"},
	} {
		a.EventLog, q.RTMR3 = runtimeLog(t, tc.events...)
		err := verify()
		requireCode(t, err, "measurement.rtmr3_mismatch")
		if got := err.(*Error).Details["reason"]; got != tc.reason {
			t.Errorf("got reason %v, want %s", got, tc.reason)
		}
	}
	a.EventLog, q.RTMR3 = runtimeLog(t, runtimeEvent{"compose-hash", strings.Repeat("11", 32)}, ready)
	requireCode(t, verify(), "measurement.app_compose_mrconfigid_mismatch")
	a.EventLog, q.RTMR3 = runtimeLog(t, runtimeEvent{"test:name", ""}, ready)
	requireCode(t, verify(), "measurement.event_log_invalid")
	a.EventLog, q.RTMR3 = runtimeLog(t, ready)
	var events []map[string]any
	if err := json.Unmarshal(a.EventLog, &events); err != nil {
		t.Fatal(err)
	}
	events[0]["event_type"] = 0
	a.EventLog = fixtureJSON(t, events)
	requireCode(t, verify(), "measurement.event_log_invalid")
	delete(events[0], "event_type")
	a.EventLog = fixtureJSON(t, events)
	requireCode(t, verify(), "measurement.event_log_invalid")
}

func TestGatewayAttestationTLSBinding(t *testing.T) {
	a, q, _ := attestationFixture(t, Ed25519)
	o := VerificationOptions{}
	fp := bytes.Repeat([]byte{1}, 32)
	key, _ := unhex(a.Signer.SigningAddress)
	binding := sha256.Sum256(append(key, fp...))
	copy(q.ReportData, binding[:])
	a.SPKIFingerprint = hex.EncodeToString(fp)
	o.CPU.Intel = fixedQuote(q)
	if _, e := VerifyGatewayAttestation(context.Background(), a, ClientBinding{Nonce: a.Nonce, SPKIFingerprint: a.SPKIFingerprint}, o); e != nil {
		t.Fatal(e)
	}
	_, e := VerifyGatewayAttestation(context.Background(), a, ClientBinding{Nonce: a.Nonce, SPKIFingerprint: strings.Repeat("22", 32)}, o)
	requireCode(t, e, "binding.spki_fingerprint_mismatch")
}
