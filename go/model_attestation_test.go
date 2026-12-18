package nearai

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestAMDRejectsUnsupportedReportOrCPU(t *testing.T) {
	proof, err := os.ReadFile("../test-fixtures/milan.scale")
	if err != nil {
		t.Fatal(err)
	}
	model, _, _ := attestationFixture(t, Ed25519)
	for _, version := range []uint32{3, 5} {
		// Changing the version does not make the Milan CPU an approved Turin stepping.
		binary.LittleEndian.PutUint32(proof[4:8], version)
		model.DstackAttestation = hex.EncodeToString(proof)
		_, err = VerifyModelAttestation(context.Background(), model, ClientBinding{Nonce: model.Nonce}, VerificationOptions{})
		requireCode(t, err, "quote.verification_failed")
	}
}

func TestInvalidDstackEvidenceCannotUseValidIntelQuote(t *testing.T) {
	model, quote, _ := attestationFixture(t, Ed25519)
	model.DstackAttestation = "ff"
	_, err := VerifyModelAttestation(t.Context(), model, ClientBinding{Nonce: model.Nonce}, VerificationOptions{CPU: CPUVerifiers{Intel: fixedQuote(quote)}})
	requireCode(t, err, "quote.verification_failed")
}

func TestSignedSNPMeasurements(t *testing.T) {
	path := os.Getenv("NEARAI_SNP_REPORT")
	if path == "" {
		t.Skip("set NEARAI_SNP_REPORT to a signed model report to verify against AMD KDS")
	}
	launch := os.Getenv("NEARAI_SNP_MEASUREMENT")
	compose := os.Getenv("NEARAI_SNP_COMPOSE_HASH")
	if launch == "" || compose == "" {
		t.Fatal("provide NEARAI_SNP_MEASUREMENT and NEARAI_SNP_COMPOSE_HASH as reference hex values")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	model, err := decodeAttestation(raw, true)
	if err != nil {
		t.Fatal(err)
	}
	_, measured, err := verifyModelHardware(t.Context(), model, VerificationOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !sameHex(measured.SNPLaunchMeasurement, launch) || !sameHex(measured.ComposeHash, compose) {
		t.Fatal("signed launch measurement or compose hash differs from the reference")
	}
}

func TestAttestationRejectsTampering(t *testing.T) {
	tests := []struct {
		name, code string
		mutate     func(*Attestation, *QuoteVerificationResult, *ClientBinding, *VerificationOptions)
	}{
		{
			"nonce",
			"binding.nonce_mismatch",
			func(a *Attestation, q *QuoteVerificationResult, b *ClientBinding, o *VerificationOptions) {
				b.Nonce = strings.Repeat("cd", 32)
			},
		},
		{
			"quote nonce",
			"binding.nonce_mismatch",
			func(a *Attestation, q *QuoteVerificationResult, b *ClientBinding, o *VerificationOptions) {
				q.ReportData[63] ^= 1
			},
		},
		{
			"signer",
			"binding.report_data_mismatch",
			func(a *Attestation, q *QuoteVerificationResult, b *ClientBinding, o *VerificationOptions) {
				q.ReportData[0] ^= 1
			},
		},
		{
			"debug",
			"policy.debug_enabled",
			func(a *Attestation, q *QuoteVerificationResult, b *ClientBinding, o *VerificationOptions) {
				q.DebugEnabled = true
			},
		},
		{
			"tcb",
			"policy.tcb_status_not_allowed",
			func(a *Attestation, q *QuoteVerificationResult, b *ClientBinding, o *VerificationOptions) {
				q.TCBStatus = "Revoked"
			},
		},
		{
			"compose",
			"measurement.app_compose_mrconfigid_mismatch",
			func(a *Attestation, q *QuoteVerificationResult, b *ClientBinding, o *VerificationOptions) {
				a.AppCompose += " "
			},
		},
		{
			"rtmr",
			"measurement.rtmr3_mismatch",
			func(a *Attestation, q *QuoteVerificationResult, b *ClientBinding, o *VerificationOptions) {
				q.RTMR3[0] ^= 1
			},
		},
		{
			"event",
			"measurement.event_log_invalid",
			func(a *Attestation, q *QuoteVerificationResult, b *ClientBinding, o *VerificationOptions) {
				a.EventLog = []byte(`[{"imr":3}]`)
			},
		},
		{
			"key",
			"binding.model_public_key_mismatch",
			func(a *Attestation, q *QuoteVerificationResult, b *ClientBinding, o *VerificationOptions) {
				a.SigningPublicKey = strings.Repeat("11", 32)
			},
		},
		{
			"gpu required",
			"policy.gpu_evidence_required",
			func(a *Attestation, q *QuoteVerificationResult, b *ClientBinding, o *VerificationOptions) {
				o.Policy.RequireGPUEvidence = true
			},
		},
		{
			"deployment",
			"provenance.verification_failed",
			func(a *Attestation, q *QuoteVerificationResult, b *ClientBinding, o *VerificationOptions) {
				o.DeploymentVerifier = func(context.Context, MeasuredDeployment) error { return errors.New("denied") }
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, q, _ := attestationFixture(t, Ed25519)
			b := ClientBinding{Nonce: a.Nonce}
			o := VerificationOptions{}
			tt.mutate(&a, &q, &b, &o)
			o.CPU.Intel = fixedQuote(q)
			_, e := VerifyModelAttestation(context.Background(), a, b, o)
			requireCode(t, e, tt.code)
		})
	}
}
func TestModelAttestationSuccess(t *testing.T) {
	a, q, _ := attestationFixture(t, Ed25519)
	o := VerificationOptions{CPU: CPUVerifiers{Intel: fixedQuote(q)}}
	v, e := VerifyModelAttestation(context.Background(), a, ClientBinding{Nonce: a.Nonce}, o)
	if e != nil || v.GPUEvidence != "not_provided" || !reflect.DeepEqual(v.Report, a) {
		t.Fatalf("%+v %v", v, e)
	}
}

func TestTCBPolicy(t *testing.T) {
	for _, tc := range []struct {
		status            string
		acceptedByDefault bool
	}{
		{"OutOfDate", true},
		{"TDRelaunchAdvised", true},
		{"TDRelaunchAdvisedConfigurationNeeded", false},
		{"Unknown", false},
	} {
		t.Run(tc.status, func(t *testing.T) {
			a, q, _ := attestationFixture(t, Ed25519)
			q.TCBStatus = tc.status
			options := VerificationOptions{CPU: CPUVerifiers{Intel: fixedQuote(q)}}
			binding := ClientBinding{Nonce: a.Nonce}

			_, err := VerifyModelAttestation(context.Background(), a, binding, options)
			if tc.acceptedByDefault {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				requireCode(t, err, "policy.tcb_status_not_allowed")
			}
			options.Policy.AcceptedTCBStatuses = []string{tc.status}
			if _, err := VerifyModelAttestation(context.Background(), a, binding, options); err != nil {
				t.Fatal(err)
			}
			options.Policy.AcceptedTCBStatuses = []string{"UpToDate"}
			_, err = VerifyModelAttestation(context.Background(), a, binding, options)
			requireCode(t, err, "policy.tcb_status_not_allowed")
		})
	}
}

func TestCollateralRejectsHardwareVerifiersAndAllowsDeploymentPolicy(t *testing.T) {
	a, q, _ := attestationFixture(t, Ed25519)
	binding := ClientBinding{Nonce: a.Nonce}
	cpu := localFixtureQuote{q}
	for name, opts := range map[string]VerificationOptions{
		"Intel":  {CPU: CPUVerifiers{Intel: fixedQuote(q)}},
		"AMD":    {CPU: CPUVerifiers{AMD: CreateDefaultAMDCPUVerifier("")}},
		"NVIDIA": {GPU: GPUVerifiers{NVIDIA: func(context.Context, string) error { return nil }}},
	} {
		t.Run(name, func(t *testing.T) {
			opts.Collateral = &ModelCollateral{CPU: cpu}
			_, err := VerifyModelAttestation(t.Context(), a, binding, opts)
			requireCode(t, err, "input.invalid")
			opts.Collateral = &GatewayCollateral{CPU: cpu}
			_, err = VerifyGatewayAttestation(t.Context(), a, binding, opts)
			requireCode(t, err, "input.invalid")
		})
	}
	verified, err := VerifyModelAttestation(t.Context(), a, binding, VerificationOptions{
		Collateral:         &ModelCollateral{CPU: cpu},
		DeploymentVerifier: func(context.Context, MeasuredDeployment) error { return nil },
	})
	if err != nil || verified.DeploymentProvenance != "verified" {
		t.Fatalf("offline deployment verification failed: %v", err)
	}
}
