package nearai

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"

	"context"
	"github.com/nearai/inference-sdk/go/internal/dcap"
	"testing"
)

func TestDefaultQuoteVerifierRejectsMalformedQuote(t *testing.T) {
	_, e := CreateTDXQuoteVerifier("")(context.Background(), "ff")
	requireCode(t, e, "quote.verification_failed")
}

func TestQuoteVerifierPreservesSDKError(t *testing.T) {
	a, _, _ := attestationFixture(t, Ed25519)
	original := &Error{Code: "quote.collateral_unavailable", Retryable: true}
	options := VerificationOptions{QuoteVerifier: func(context.Context, string) (QuoteVerificationResult, error) {
		return QuoteVerificationResult{}, original
	}}

	_, err := VerifyModelAttestation(context.Background(), a, ClientBinding{Nonce: a.Nonce}, options)
	if err != original {
		t.Fatalf("quote error changed: %v", err)
	}
}

func TestLocalIntelMaterialsVerifySignedQuote(t *testing.T) {
	sample, err := os.ReadFile("internal/dcap/testdata/tdx_quote_collateral.json")
	if err != nil {
		t.Fatal(err)
	}
	var c dcap.QuoteCollateralV3
	if err = json.Unmarshal(sample, &c); err != nil {
		t.Fatal(err)
	}
	response := func(body []byte, header, chain string) IntelPCSResponse {
		return IntelPCSResponse{body, http.Header{header: {url.PathEscape(chain)}}}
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
	decoded, err := collateral.decode()
	if err != nil {
		t.Fatal(err)
	}
	quote, err := os.ReadFile("internal/dcap/testdata/tdx_quote")
	if err != nil {
		t.Fatal(err)
	}
	report, err := dcap.VerifyContext(context.Background(), quote, decoded, 1751328000)
	if err != nil || report.Status != "UpToDate" {
		t.Fatalf("signed quote: %v", err)
	}
	a, _, _ := attestationFixture(t, Ed25519)
	cpu := &IntelVerificationMaterials{Collateral: collateral}
	_, err = VerifyModelAttestationLocal(context.Background(), a, ClientBinding{Nonce: a.Nonce}, ModelVerificationMaterials{CPU: cpu, ComposeManager: cpu}, AttestationPolicy{})
	requireCode(t, err, "input.invalid")
}
