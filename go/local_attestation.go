package nearai

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/nearai/inference-sdk/go/internal/dcap"
)

// IntelCollateralParams identifies the Intel PCS collateral for an embedded PCK chain.
type IntelCollateralParams struct {
	FMSPC string
	CA    string
}

// ParseIntelCollateralParams reads PCS lookup parameters without verifying the quote.
func ParseIntelCollateralParams(encoded string) (IntelCollateralParams, error) {
	raw, err := unhex(encoded)
	if err != nil {
		return IntelCollateralParams{}, err
	}
	quote, err := dcap.ParseQuote(raw)
	if err != nil {
		return IntelCollateralParams{}, err
	}
	if quote.FMSPC == "" || quote.CA == "" {
		return IntelCollateralParams{}, errors.New("missing embedded PCK certificate chain")
	}
	return IntelCollateralParams{FMSPC: strings.ToLower(quote.FMSPC), CA: quote.CA}, nil
}

// IntelPCSResponse contains the original PCS/PCCS body and response headers.
type IntelPCSResponse struct {
	Body    []byte
	Headers http.Header
}

type IntelTDXCollateral struct {
	PCKCRL, TCBInfo, QEIdentity IntelPCSResponse
	RootCACRL                   []byte
	PCKCertificate              *IntelPCSResponse
}

// CPUVerificationMaterials selects the CPU verification implementation.
type CPUVerificationMaterials interface {
	localQuote(context.Context, string) (QuoteVerificationResult, error)
}

type IntelVerificationMaterials struct {
	Collateral IntelTDXCollateral
}

func crlBytes(body []byte) ([]byte, error) {
	if b, err := hex.DecodeString(string(bytes.TrimSpace(body))); err == nil && len(b) > 0 {
		return b, nil
	}
	if len(body) > 0 && body[0] == 0x30 {
		return body, nil
	}
	return nil, errors.New("invalid CRL encoding")
}

func (m IntelTDXCollateral) decode(quote *dcap.Quote) (*dcap.QuoteCollateralV3, error) {
	pck, err := dcap.IssuerChain(m.PCKCRL.Headers, "SGX-PCK-CRL-Issuer-Chain")
	if err != nil {
		return nil, err
	}
	tcb, err := dcap.IssuerChain(m.TCBInfo.Headers, "SGX-TCB-Info-Issuer-Chain", "TCB-Info-Issuer-Chain")
	if err != nil {
		return nil, err
	}
	qe, err := dcap.IssuerChain(m.QEIdentity.Headers, "SGX-Enclave-Identity-Issuer-Chain")
	if err != nil {
		return nil, err
	}
	rootCRL, err := crlBytes(m.RootCACRL)
	if err != nil {
		return nil, err
	}
	pckCRL, err := crlBytes(m.PCKCRL.Body)
	if err != nil {
		return nil, err
	}
	c, err := dcap.DecodeCollateral(pck, tcb, qe, rootCRL, pckCRL, m.TCBInfo.Body, m.QEIdentity.Body)
	if err != nil {
		return nil, err
	}
	if cert := m.PCKCertificate; cert != nil {
		c.PCKCertificateChain, err = dcap.DecodePCKCertificate(quote, cert.Headers, cert.Body)
		if err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (m *IntelVerificationMaterials) localQuote(ctx context.Context, encoded string) (QuoteVerificationResult, error) {
	if m == nil {
		return QuoteVerificationResult{}, failure("input.invalid", errors.New("missing CPU materials"))
	}
	quote, parsed, err := parseQuote(ctx, encoded)
	if err != nil {
		return QuoteVerificationResult{}, err
	}
	collateral, err := m.Collateral.decode(parsed)
	if err != nil {
		return QuoteVerificationResult{}, failure("input.invalid", err)
	}
	return verifyWithCollateral(ctx, quote, collateral)
}

type GPUVerificationMaterials interface {
	verifyPayload(payload, nonce string) error
}

type NvidiaVerificationMaterials struct {
	// RequestPayload is the exact request body sent to NRAS for this JWT.
	RequestPayload string
	AttestationJWT string
	// TrustedJWKS is the JSON body obtained independently from a trusted NVIDIA key source.
	TrustedJWKS json.RawMessage
}

func (m *NvidiaVerificationMaterials) verifyPayload(payload, nonce string) error {
	if m == nil || m.RequestPayload != payload {
		return failure("input.invalid", errors.New("missing or mismatched GPU materials"))
	}
	return verifyNrasJWT(m.AttestationJWT, m.TrustedJWKS, nonce)
}

type GatewayVerificationMaterials struct {
	CPU CPUVerificationMaterials
}

// VerifyGatewayAttestationLocal verifies Gateway evidence with caller-supplied CPU materials without HTTP requests.
func VerifyGatewayAttestationLocal(ctx context.Context, a Attestation, b ClientBinding, materials GatewayVerificationMaterials, policy AttestationPolicy) (VerifiedAttestation, error) {
	if materials.CPU == nil {
		return VerifiedAttestation{}, failure("input.invalid", errors.New("missing CPU materials"))
	}
	return VerifyGatewayAttestation(ctx, a, b, VerificationOptions{Policy: policy, QuoteVerifier: materials.CPU.localQuote})
}

type ModelVerificationMaterials struct {
	CPU            CPUVerificationMaterials
	GPU            GPUVerificationMaterials
	ComposeManager CPUVerificationMaterials
}

// VerifyModelAttestationLocal verifies a model report using caller-supplied materials without HTTP requests.
func VerifyModelAttestationLocal(ctx context.Context, a Attestation, b ClientBinding, materials ModelVerificationMaterials, policy AttestationPolicy) (VerifiedAttestation, error) {
	if materials.CPU == nil {
		return VerifiedAttestation{}, failure("input.invalid", errors.New("missing CPU materials"))
	}
	if materials.ComposeManager != nil && a.ComposeManagerAttestation == nil {
		return VerifiedAttestation{}, failure("input.invalid", errors.New("missing Compose Manager report"))
	}
	options := VerificationOptions{Policy: policy, QuoteVerifier: materials.CPU.localQuote, GPUVerifier: func(_ context.Context, payload string) error {
		if materials.GPU == nil {
			return failure("input.invalid", errors.New("missing GPU materials"))
		}
		return materials.GPU.verifyPayload(payload, b.Nonce)
	}}
	var managerOptions *VerificationOptions
	if materials.ComposeManager != nil {
		managerOptions = &VerificationOptions{Policy: policy, QuoteVerifier: materials.ComposeManager.localQuote}
	}
	result, err := verifyModelAttestation(ctx, a, b, options, managerOptions)
	if err == nil && result.GPUEvidence == "verified" {
		result.GPUEvidence = "nonce_only"
	}
	return result, err
}
