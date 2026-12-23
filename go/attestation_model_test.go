package nearai

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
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
		_, err = VerifyModelAttestation(context.Background(), model, ClientBinding{Nonce: model.Nonce}, ModelVerificationOptions{})
		requireCode(t, err, "quote.verification_failed")
	}
}

func TestInvalidDstackEvidenceCannotUseValidIntelQuote(t *testing.T) {
	model, quote, _ := attestationFixture(t, Ed25519)
	model.DstackAttestation = "ff"
	_, err := VerifyModelAttestation(t.Context(), model, ClientBinding{Nonce: model.Nonce}, ModelVerificationOptions{CPU: CPUVerifiers{Intel: fixedQuote(quote)}})
	requireCode(t, err, "quote.verification_failed")
}

func TestAttestationRejectsTampering(t *testing.T) {
	tests := []struct {
		name, code string
		mutate     func(*Attestation, *QuoteVerificationResult, *ClientBinding, *ModelVerificationOptions)
	}{
		{
			"nonce",
			"binding.nonce_mismatch",
			func(a *Attestation, q *QuoteVerificationResult, b *ClientBinding, o *ModelVerificationOptions) {
				b.Nonce = strings.Repeat("cd", 32)
			},
		},
		{
			"quote nonce",
			"binding.nonce_mismatch",
			func(a *Attestation, q *QuoteVerificationResult, b *ClientBinding, o *ModelVerificationOptions) {
				q.ReportData[63] ^= 1
			},
		},
		{
			"signer",
			"binding.report_data_mismatch",
			func(a *Attestation, q *QuoteVerificationResult, b *ClientBinding, o *ModelVerificationOptions) {
				q.ReportData[0] ^= 1
			},
		},
		{
			"debug",
			"policy.debug_enabled",
			func(a *Attestation, q *QuoteVerificationResult, b *ClientBinding, o *ModelVerificationOptions) {
				q.DebugEnabled = true
			},
		},
		{
			"tcb",
			"policy.tcb_status_not_allowed",
			func(a *Attestation, q *QuoteVerificationResult, b *ClientBinding, o *ModelVerificationOptions) {
				q.TCBStatus = "Revoked"
			},
		},
		{
			"compose",
			"measurement.app_compose_mrconfigid_mismatch",
			func(a *Attestation, q *QuoteVerificationResult, b *ClientBinding, o *ModelVerificationOptions) {
				a.AppCompose += " "
			},
		},
		{
			"rtmr",
			"measurement.rtmr3_mismatch",
			func(a *Attestation, q *QuoteVerificationResult, b *ClientBinding, o *ModelVerificationOptions) {
				q.RTMR3[0] ^= 1
			},
		},
		{
			"key",
			"binding.model_public_key_mismatch",
			func(a *Attestation, q *QuoteVerificationResult, b *ClientBinding, o *ModelVerificationOptions) {
				a.SigningPublicKey = strings.Repeat("11", 32)
			},
		},
		{
			"gpu required",
			"policy.gpu_evidence_required",
			func(a *Attestation, q *QuoteVerificationResult, b *ClientBinding, o *ModelVerificationOptions) {
				o.Policy.RequireGPUEvidence = true
			},
		},
	}
	sources := map[string]string{
		"nonce": "attestationNonce", "quote nonce": "quoteReportData", "signer": "signerBinding",
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, q, _ := attestationFixture(t, Ed25519)
			b := ClientBinding{Nonce: a.Nonce}
			o := ModelVerificationOptions{}
			tt.mutate(&a, &q, &b, &o)
			o.CPU.Intel = fixedQuote(q)
			_, e := VerifyModelAttestation(context.Background(), a, b, o)
			requireCode(t, e, tt.code)
			if source := sources[tt.name]; source != "" {
				var failure *Error
				if !errors.As(e, &failure) || failure.Details["source"] != source {
					t.Fatalf("expected source %s, got %#v", source, e)
				}
			}
		})
	}
}

func TestModelRejectsUnsupportedMRConfigIDVersion(t *testing.T) {
	a, q, _ := attestationFixture(t, Ed25519)
	q.MRConfigID[0] = 2
	_, err := VerifyModelAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, ModelVerificationOptions{CPU: CPUVerifiers{Intel: fixedQuote(q)}})
	var sdk *Error
	if !errors.As(err, &sdk) || sdk.Code != "measurement.mrconfigid_invalid" || sdk.Details["reason"] != "unsupported_version" || sdk.Details["version"] != 2 {
		t.Fatalf("unexpected MRCONFIGID rejection: %#v", err)
	}
}

func TestModelGPUVerifierErrors(t *testing.T) {
	a, q, _ := attestationFixture(t, Ed25519)
	payload := `{"nonce":"` + a.Nonce + `"}`
	a.NvidiaPayload = &payload
	verify := func(rejection error) error {
		_, err := VerifyModelAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, ModelVerificationOptions{
			CPU: CPUVerifiers{Intel: fixedQuote(q)},
			GPU: GPUVerifiers{NVIDIA: func(context.Context, string) error { return rejection }},
		})
		return err
	}
	cause := errors.New("GPU evidence was rejected")
	err := verify(cause)
	var sdk *Error
	if !errors.As(err, &sdk) || sdk.Code != "gpu.attestation_rejected" || sdk.Details["source"] != "custom_verifier" || sdk.Retryable || !errors.Is(err, cause) {
		t.Fatalf("unexpected custom verifier error: %#v", err)
	}
	rejection := &Error{Code: "gpu.jwks_request_failed", Retryable: true}
	if !requireCode(t, verify(rejection), rejection.Code).Retryable {
		t.Fatal("GPU verifier error lost retryability")
	}
	for _, original := range []error{context.Canceled, context.DeadlineExceeded} {
		if got := verify(original); !errors.Is(got, original) {
			t.Fatalf("verifier returned %v, got %v", original, got)
		}
	}
}

func TestModelAttestationSuccess(t *testing.T) {
	a, q, _ := attestationFixture(t, Ed25519)
	o := ModelVerificationOptions{CPU: CPUVerifiers{Intel: fixedQuote(q)}}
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
			options := ModelVerificationOptions{CPU: CPUVerifiers{Intel: fixedQuote(q)}}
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

func TestCollateralRejectsHardwareVerifiers(t *testing.T) {
	a, q, _ := attestationFixture(t, Ed25519)
	binding := ClientBinding{Nonce: a.Nonce}
	cpu := localFixtureQuote{q}
	for name, opts := range map[string]ModelVerificationOptions{
		"Intel":  {CPU: CPUVerifiers{Intel: fixedQuote(q)}},
		"AMD":    {CPU: CPUVerifiers{AMD: CreateDefaultAMDCPUVerifier()}},
		"NVIDIA": {GPU: GPUVerifiers{NVIDIA: func(context.Context, string) error { return nil }}},
	} {
		t.Run(name, func(t *testing.T) {
			opts.Collateral = &ModelCollateral{CPU: cpu}
			_, err := VerifyModelAttestation(t.Context(), a, binding, opts)
			requireCode(t, err, "input.invalid")
			if opts.GPU.NVIDIA == nil {
				gateway := GatewayVerificationOptions{CPU: opts.CPU, Collateral: &GatewayCollateral{CPU: cpu}}
				_, err = VerifyGatewayAttestation(t.Context(), a, binding, gateway)
				requireCode(t, err, "input.invalid")
			}
		})
	}
}

func TestSingleAttestationRejectsDeploymentPolicy(t *testing.T) {
	a, q, _ := attestationFixture(t, Ed25519)
	opts := ModelVerificationOptions{CPU: CPUVerifiers{Intel: fixedQuote(q)}}
	opts.Policy.Deployment = func(context.Context, string, MeasuredDeployment) error {
		t.Error("unexpected deployment callback for a single report")
		return nil
	}
	binding := ClientBinding{Nonce: a.Nonce}
	gateway := GatewayVerificationOptions{CPU: opts.CPU, Policy: GatewayVerificationPolicy{Deployment: opts.Policy.Deployment}}
	_, gatewayErr := VerifyGatewayAttestation(t.Context(), a, binding, gateway)
	_, modelErr := VerifyModelAttestation(t.Context(), a, binding, opts)
	for _, err := range []error{gatewayErr, modelErr} {
		var sdk *Error
		if !errors.As(err, &sdk) || sdk.Code != "input.invalid" ||
			sdk.Details["field"] != "Policy.Deployment" || sdk.Details["reason"] != "unsupported_policy" {
			t.Fatalf("expected unsupported deployment policy error, got %#v", err)
		}
	}
}

func TestMalformedModelReportData(t *testing.T) {
	for _, tc := range []struct {
		reported, source, reason string
	}{
		{"zz", "reportedQuoteData", "invalid_hex"},
		{strings.Repeat("00", 63), "reportedQuoteData", "wrong_length"},
		{strings.Repeat("00", 64), "quoteReportData", "wrong_length"},
	} {
		t.Run(tc.source+"/"+tc.reason, func(t *testing.T) {
			a, q, _ := attestationFixture(t, Ed25519)
			a.ReportedQuoteData = tc.reported
			if tc.source == "quoteReportData" {
				q.ReportData = q.ReportData[:63]
			}
			_, err := VerifyModelAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, ModelVerificationOptions{CPU: CPUVerifiers{Intel: fixedQuote(q)}})
			details := map[string]any{"source": tc.source, "reason": tc.reason, "expectedBytes": 64}
			if tc.reason == "wrong_length" {
				details["actualBytes"] = 63
			}
			var sdk *Error
			if !errors.As(err, &sdk) || sdk.Code != "binding.report_data_invalid" || !maps.Equal(sdk.Details, details) {
				t.Fatalf("unexpected failure: %#v", err)
			}
		})
	}
}

func TestEventLogErrorsPrecedeComposeModelBindingAndGPU(t *testing.T) {
	raw, err := os.ReadFile("../test-fixtures/attestation-event-errors.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ Name, Log, Code, Reason, Path string }
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			a, q, _ := attestationFixture(t, Ed25519)
			a.EventLog, _ = json.Marshal(tc.Log)
			a.AppCompose = "changed"
			a.ReportedQuoteData = strings.Repeat("ff", 64)
			payload := `{"nonce":"` + a.Nonce + `"}`
			a.NvidiaPayload = &payload
			var opts ModelVerificationOptions
			calls := 0
			opts.CPU.Intel = func(context.Context, string) (QuoteVerificationResult, error) {
				calls++
				return q, nil
			}
			opts.GPU.NVIDIA = func(context.Context, string) error {
				t.Fatal("unexpected GPU verification")
				return nil
			}
			opts.DeploymentVerifier = func(context.Context, MeasuredDeployment) error {
				t.Fatal("unexpected deployment policy")
				return nil
			}
			_, err := VerifyModelAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, opts)
			var sdk *Error
			if !errors.As(err, &sdk) || sdk.Code != tc.Code || sdk.Details["reason"] != tc.Reason || calls != 1 {
				t.Fatalf("unexpected error %#v after %d quote verifications", err, calls)
			}
			if path, _ := sdk.Details["path"].(string); path != tc.Path {
				t.Fatalf("path %q, want %q", path, tc.Path)
			}
			if tc.Reason == "wrong_length" && (sdk.Details["expectedBytes"] != 48 || sdk.Details["actualBytes"] != 1) {
				t.Fatalf("unexpected length details: %#v", sdk.Details)
			}
		})
	}
}

func TestCustomIntelVerifierRejectsTruncatedRegister(t *testing.T) {
	for _, field := range []string{"mrConfigId", "rtMr3"} {
		t.Run(field, func(t *testing.T) {
			a, q, _ := attestationFixture(t, Ed25519)
			if field == "mrConfigId" {
				q.MRConfigID = q.MRConfigID[:47]
			} else {
				q.RTMR3 = q.RTMR3[:47]
			}
			_, err := VerifyModelAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, ModelVerificationOptions{CPU: CPUVerifiers{Intel: fixedQuote(q)}})
			var sdk *Error
			want := map[string]any{"path": "quote." + field, "expected": "48 bytes", "actual": "47 bytes"}
			if !errors.As(err, &sdk) || sdk.Code != "quote.invalid_result" || !maps.Equal(sdk.Details, want) {
				t.Fatalf("unexpected error: %#v", err)
			}
		})
	}
}

func TestModelRejectsMalformedSignerBeforeQuote(t *testing.T) {
	for _, tc := range []struct {
		algo     SigningAlgo
		address  string
		expected int
	}{
		{Ed25519, "00", 32},
		{ECDSA, "00", 20},
		{Ed25519, "zz", 0},
	} {
		t.Run(string(tc.algo)+"/"+tc.address, func(t *testing.T) {
			a, q, _ := attestationFixture(t, tc.algo)
			a.Signer.SigningAddress = tc.address
			var opts ModelVerificationOptions
			opts.CPU.Intel = func(context.Context, string) (QuoteVerificationResult, error) {
				t.Fatal("unexpected Intel verification")
				return q, nil
			}
			_, err := VerifyModelAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, opts)
			want := map[string]any{"field": "attestation.signer.signingAddress", "reason": "invalid_hex"}
			if tc.expected != 0 {
				want["reason"], want["expectedBytes"], want["actualBytes"] = "wrong_length", tc.expected, 1
			}
			var sdk *Error
			if !errors.As(err, &sdk) || sdk.Code != "input.invalid" || sdk.Retryable || !maps.Equal(sdk.Details, want) {
				t.Fatalf("unexpected signer error: %#v", err)
			}
		})
	}
}
