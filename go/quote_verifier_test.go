package nearai

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"

	"context"
	"github.com/nearai/inference-sdk/go/internal/dcap"
	"testing"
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
	var options VerificationOptions
	options.CPU.Intel = func(context.Context, string) (QuoteVerificationResult, error) {
		return QuoteVerificationResult{}, original
	}

	_, err := VerifyModelAttestation(context.Background(), a, ClientBinding{Nonce: a.Nonce}, options)
	if err != original {
		t.Fatalf("quote error changed: %v", err)
	}
}

func localIntelCollateral(t *testing.T, escape func(string) string) IntelTDXCollateral {
	t.Helper()
	sample, err := os.ReadFile("internal/dcap/testdata/tdx_quote_collateral.json")
	if err != nil {
		t.Fatal(err)
	}
	var c dcap.QuoteCollateralV3
	if err = json.Unmarshal(sample, &c); err != nil {
		t.Fatal(err)
	}
	response := func(body []byte, header, chain string) IntelPCSResponse {
		return IntelPCSResponse{body, http.Header{header: {escape(chain)}}}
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
	raw, err := os.ReadFile("internal/dcap/testdata/tdx_quote")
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

func TestIntelCollateralFromPCCSVerifiesSignedQuote(t *testing.T) {
	raw, err := os.ReadFile("internal/dcap/testdata/tdx_quote")
	if err != nil {
		t.Fatal(err)
	}
	quote, err := dcap.ParseQuoteContext(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}

	// Serve the original signed PCS documents under a custom proxy prefix.
	sample := localIntelCollateral(t, url.PathEscape)
	responses := map[string]IntelPCSResponse{
		"/proxy/sgx/certification/v4/pckcrl?ca=platform&encoding=der": sample.PCKCRL,
		"/proxy/sgx/certification/v4/rootcacrl":                       {Body: sample.RootCACRL},
		"/proxy/tdx/certification/v4/tcb?fmspc=B0C06F000000":          sample.TCBInfo,
		"/proxy/tdx/certification/v4/qe/identity?update=standard":     sample.QEIdentity,
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response, ok := responses[r.URL.RequestURI()]
		if !ok || r.Method != http.MethodGet {
			t.Errorf("unexpected PCCS request: %s %s", r.Method, r.URL)
			http.NotFound(w, r)
			return
		}
		for name, values := range response.Headers {
			w.Header()[name] = values
		}
		w.Write(response.Body)
	}))
	defer server.Close()

	collateral, err := dcap.GetCollateral(t.Context(), server.URL+"/proxy/tdx/certification/v4/", quote)
	if err != nil {
		t.Fatal(err)
	}
	report, err := dcap.VerifyContext(t.Context(), raw, collateral, 1751328000)
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != "UpToDate" {
		t.Fatalf("unexpected TCB status: %s", report.Status)
	}
}

func TestLocalIntelCollateralVerifiesSignedQuote(t *testing.T) {
	quote, err := os.ReadFile("internal/dcap/testdata/tdx_quote")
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
	a, _, _ := attestationFixture(t, Ed25519)
	cpu := localIntelCollateral(t, url.PathEscape)
	_, err = VerifyModelAttestation(context.Background(), a, ClientBinding{Nonce: a.Nonce}, VerificationOptions{Collateral: &ModelCollateral{CPU: &cpu, ComposeManager: &cpu}})
	requireCode(t, err, "input.invalid")
}

func TestOfflineIntelCollateralRejectsSNPWithoutKDS(t *testing.T) {
	report, err := os.ReadFile("../rs/src/dstack/fixtures/turin.scale")
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	old := amdKDS.client.Transport
	t.Cleanup(func() { amdKDS.client.Transport = old })
	amdKDS.client.Transport = gpuTestTransport(func(*http.Request) (*http.Response, error) {
		requests.Add(1)
		return nil, fmt.Errorf("unexpected AMD KDS request")
	})
	a, _, _ := attestationFixture(t, Ed25519)
	a.DstackAttestation = hex.EncodeToString(report)
	_, err = VerifyModelAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, VerificationOptions{Collateral: &ModelCollateral{CPU: &IntelTDXCollateral{}}})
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
		_, err := VerifyGatewayAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, VerificationOptions{Collateral: &gatewayCollateral})
		if level == matched {
			requireCode(t, err, "quote.verification_failed")
		} else {
			requireCode(t, err, "input.invalid")
		}
	}
}
