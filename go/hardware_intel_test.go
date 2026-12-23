package nearai

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nearai/inference-sdk/go/internal/dcap"
)

func TestDefaultIntelCPUVerifierRejectsMalformedQuote(t *testing.T) {
	_, e := CreateDefaultIntelCPUVerifier()(context.Background(), "ff")
	requireCode(t, e, "quote.verification_failed")
}

func TestDefaultVerifiersRejectMultipleConfigurations(t *testing.T) {
	_, err := CreateDefaultIntelCPUVerifier("one", "two")(t.Context(), "")
	requireCode(t, err, "api.invalid_input")
	_, err = CreateDefaultAMDCPUVerifier("one", "two")(t.Context(), SNPReportEvidence{})
	requireCode(t, err, "api.invalid_input")
	var options DefaultNVIDIAGPUVerifierOptions
	err = CreateDefaultNVIDIAGPUVerifier(options, options)(t.Context(), "")
	requireCode(t, err, "api.invalid_input")
}

func TestDefaultVerifiersRejectBaseURLQueriesAndAllFragments(t *testing.T) {
	for _, suffix := range []string{"?route=one", "#section", "?", "#", "?route=one#section"} {
		target := "https://example.com/proxy/attest" + suffix
		check := func(field string, err error) {
			t.Helper()
			e, ok := err.(*Error)
			if !ok || e.Code != "input.invalid" || e.Retryable || e.Details["field"] != field || e.Details["reason"] != "invalid_url" {
				t.Fatalf("%s with %q: got %#v", field, suffix, err)
			}
		}
		_, err := CreateDefaultIntelCPUVerifier(target)(t.Context(), "")
		check("pccsURL", err)
		_, err = CreateDefaultAMDCPUVerifier(target)(t.Context(), SNPReportEvidence{})
		check("kdsURL", err)
		if strings.Contains(suffix, "#") {
			check("NRASURL", CreateDefaultNVIDIAGPUVerifier(DefaultNVIDIAGPUVerifierOptions{NRASURL: target})(t.Context(), ""))
			check("JWKSURL", CreateDefaultNVIDIAGPUVerifier(DefaultNVIDIAGPUVerifierOptions{JWKSURL: target})(t.Context(), ""))
		}
	}
}

func TestIntelCPUVerifierPreservesSDKError(t *testing.T) {
	a, _, _ := attestationFixture(t, Ed25519)
	original := &Error{Code: "quote.collateral_unavailable", Retryable: true}
	var options ModelVerificationOptions
	options.CPU.Intel = func(context.Context, string) (QuoteVerificationResult, error) {
		return QuoteVerificationResult{}, original
	}

	_, err := VerifyModelAttestation(context.Background(), a, ClientBinding{Nonce: a.Nonce}, options)
	if !requireCode(t, err, original.Code).Retryable {
		t.Fatal("Intel verifier error lost retryability")
	}
}

func localIntelCollateral(t *testing.T, escape func(string) string) IntelTDXCollateral {
	t.Helper()
	sample, err := os.ReadFile("../test-fixtures/dcap/tdx_quote_collateral.json")
	if err != nil {
		t.Fatal(err)
	}
	var c dcap.QuoteCollateralV3
	if err = json.Unmarshal(sample, &c); err != nil {
		t.Fatal(err)
	}
	response := func(body []byte, header, chain string) IntelPCSResponse {
		return IntelPCSResponse{Body: body, Headers: http.Header{header: {escape(chain)}}}
	}
	signed := func(field, doc string, sig []byte) []byte {
		return []byte(fmt.Sprintf(`{"signature":"%x","%s":%s}`, sig, field, doc))
	}
	collateral := IntelTDXCollateral{
		RootCACRL:  []byte(hex.EncodeToString(c.RootCACRL)),
		PCKCRL:     response(c.PCKCRL, "sgx-pck-crl-issuer-chain", c.PCKCRLIssuerChain),
		TCBInfo:    response(signed("tcbInfo", c.TCBInfo, c.TCBInfoSignature), "TCB-Info-Issuer-Chain", c.TCBInfoIssuerChain),
		QEIdentity: response(signed("enclaveIdentity", c.QEIdentity, c.QEIdentitySignature), "SGX-Enclave-Identity-Issuer-Chain", c.QEIdentityIssuerChain),
	}
	return collateral
}

func TestModelIntelQuoteForCollateral(t *testing.T) {
	raw, err := os.ReadFile("../test-fixtures/dcap/tdx_quote")
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := os.ReadFile("../test-fixtures/tdx-quote.scale")
	if err != nil {
		t.Fatal(err)
	}
	want := hex.EncodeToString(raw)
	for _, report := range []Attestation{{IntelQuote: want}, {DstackAttestation: hex.EncodeToString(envelope)}} {
		quote, err := ModelIntelQuote(t.Context(), report)
		if err != nil || quote != want {
			t.Fatalf("wrong TDX quote: %v", err)
		}
		intel, err := ParseIntelCollateralParams(quote)
		if err != nil {
			t.Fatal(err)
		}
		params, err := ParseModelCollateralParams(t.Context(), report)
		if err != nil || params.CPU != intel || params.ComposeManager != nil {
			t.Fatalf("unexpected TDX lookup: %+v, %v", params, err)
		}
	}
	snp, err := os.ReadFile("../test-fixtures/turin-with-chain.scale")
	if err != nil {
		t.Fatal(err)
	}
	report := Attestation{
		DstackAttestation: hex.EncodeToString(snp), ComposeManagerAttestation: &ComposeManagerAttestation{IntelQuote: want},
	}
	params, err := ParseModelCollateralParams(t.Context(), report)
	intel, _ := ParseIntelCollateralParams(want)
	if err != nil || params.CPU != (AMDSNPCollateralParams{CRLPath: "/vcek/v1/Turin/crl"}) || params.ComposeManager == nil || *params.ComposeManager != intel {
		t.Fatalf("unexpected SNP and manager lookup: %+v, %v", params, err)
	}
	ppid, err := os.ReadFile("../test-fixtures/tdx-quote-encrypted-ppid")
	if err != nil {
		t.Fatal(err)
	}
	report.ComposeManagerAttestation.IntelQuote = hex.EncodeToString(ppid)
	if cpu, err := ParseModelCPUCollateralParams(t.Context(), report); err != nil || cpu != params.CPU {
		t.Fatalf("CPU lookup: %v, %v", cpu, err)
	}
	if _, err := ParseModelCollateralParams(t.Context(), report); err == nil {
		t.Fatal("expected manager lookup to fail")
	}
}

func TestLocalIntelCollateralVerifiesSignedQuote(t *testing.T) {
	quote, err := os.ReadFile("../test-fixtures/dcap/tdx_quote")
	if err != nil {
		t.Fatal(err)
	}
	for name, escape := range map[string]func(string) string{"path": url.PathEscape, "query": url.QueryEscape} {
		t.Run(name, func(t *testing.T) {
			decoded, err := localIntelCollateral(t, escape).decode(nil)
			if err != nil {
				t.Fatal(err)
			}
			report, err := dcap.VerifyContext(t.Context(), quote, decoded, 1751328000)
			if err != nil || report.Status != "UpToDate" {
				t.Fatalf("signed quote: %v", err)
			}
		})
	}
}

func TestOfflineIntelCollateralRejectsSNPWithoutKDS(t *testing.T) {
	report, err := os.ReadFile("../test-fixtures/turin.scale")
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	http.DefaultTransport = gpuTestTransport(func(*http.Request) (*http.Response, error) {
		requests.Add(1)
		return nil, fmt.Errorf("unexpected AMD KDS request")
	})
	a, _, _ := attestationFixture(t, Ed25519)
	a.DstackAttestation = hex.EncodeToString(report)
	_, err = VerifyModelAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, ModelVerificationOptions{Collateral: &ModelCollateral{CPU: &IntelTDXCollateral{}}})
	requireCode(t, err, "input.invalid")
	if got := requests.Load(); got != 0 {
		t.Fatalf("offline verification made %d KDS requests", got)
	}
}

func TestLocalGatewayPCKTCB(t *testing.T) {
	quote, err := os.ReadFile("../test-fixtures/tdx-quote-encrypted-ppid")
	if err != nil {
		t.Fatal(err)
	}
	a, _, _ := attestationFixture(t, Ed25519)
	a.IntelQuote = hex.EncodeToString(quote)
	collateral := localIntelCollateral(t, url.PathEscape)
	const matched = "000102030405060708090a0b0c0d0e0f1234"
	for _, level := range []string{matched, "ff" + matched[2:], matched[:32] + "ffff", "xx", "00"} {
		collateral.PCKCertificate = &IntelPCSResponse{Body: []byte("leaf"), Headers: http.Header{
			"SGX-PCK-Certificate-Issuer-Chain": {"issuer"}, "sgx-tcbm": {level},
		}}
		gatewayCollateral := GatewayCollateral{CPU: &collateral}
		_, err := VerifyGatewayAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, GatewayVerificationOptions{Collateral: &gatewayCollateral})
		if level == matched {
			requireCode(t, err, "quote.verification_failed")
		} else {
			requireCode(t, err, "input.invalid")
		}
	}
}

func TestInvalidVendorURLPrecedesEvidenceParsing(t *testing.T) {
	raw, err := os.ReadFile("../test-fixtures/invalid-verifier-urls.json")
	if err != nil {
		t.Fatal(err)
	}
	var targets []string
	if err := json.Unmarshal(raw, &targets); err != nil {
		t.Fatal(err)
	}
	for _, target := range append(targets, "/proxy") {
		t.Run(target, func(t *testing.T) {
			_, intelErr := CreateDefaultIntelCPUVerifier(target)(t.Context(), "")
			_, amdErr := CreateDefaultAMDCPUVerifier(target)(t.Context(), SNPReportEvidence{})
			for field, err := range map[string]error{
				"pccsURL": intelErr, "kdsURL": amdErr,
				"NRASURL": CreateDefaultNVIDIAGPUVerifier(DefaultNVIDIAGPUVerifierOptions{NRASURL: target})(t.Context(), ""),
				"JWKSURL": CreateDefaultNVIDIAGPUVerifier(DefaultNVIDIAGPUVerifierOptions{JWKSURL: target})(t.Context(), ""),
			} {
				sdk, ok := err.(*Error)
				if !ok || sdk.Code != "input.invalid" || sdk.Details["field"] != field || sdk.Details["reason"] != "invalid_url" || sdk.Retryable {
					t.Fatalf("unexpected %s error: %#v", field, err)
				}
			}
		})
	}
}
