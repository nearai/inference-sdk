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
