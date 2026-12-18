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

// AMDSNPCollateral holds raw KDS bodies. Supply VCEK and Chain only for reports without certificates.
type AMDSNPCollateral struct {
	CRL, VCEK, Chain []byte
}

func (*AMDSNPCollateral) localQuote(context.Context, string) (QuoteVerificationResult, error) {
	return QuoteVerificationResult{}, failure("input.invalid", errors.New("expected Intel TDX collateral"))
}

// CPUCollateral selects the CPU verification implementation.
type CPUCollateral interface {
	localQuote(context.Context, string) (QuoteVerificationResult, error)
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

func (m *IntelTDXCollateral) localQuote(ctx context.Context, encoded string) (QuoteVerificationResult, error) {
	if m == nil {
		return QuoteVerificationResult{}, failure("input.invalid", errors.New("missing CPU collateral"))
	}
	quote, parsed, err := parseQuote(ctx, encoded)
	if err != nil {
		return QuoteVerificationResult{}, err
	}
	collateral, err := m.decode(parsed)
	if err != nil {
		return QuoteVerificationResult{}, failure("input.invalid", err)
	}
	return verifyWithCollateral(ctx, quote, collateral)
}

type GPUCollateral interface {
	verifyPayload(payload, nonce string) error
}

type NvidiaCollateral struct {
	// RequestPayload is the exact request body sent to NRAS for this JWT.
	RequestPayload string
	AttestationJWT string
	// TrustedJWKS is the JSON body obtained independently from a trusted NVIDIA key source.
	TrustedJWKS json.RawMessage
}

func (m *NvidiaCollateral) verifyPayload(payload, nonce string) error {
	if m == nil || m.RequestPayload != payload {
		return failure("input.invalid", errors.New("missing or mismatched GPU collateral"))
	}
	return verifyNrasJWT(m.AttestationJWT, m.TrustedJWKS, nonce)
}

type GatewayCollateral struct {
	CPU CPUCollateral
}

type ModelCollateral struct {
	CPU            CPUCollateral
	GPU            GPUCollateral
	ComposeManager CPUCollateral
}

// VerificationCollateral selects caller-supplied evidence for one report.
type VerificationCollateral interface {
	verificationCollateral()
}

func (*GatewayCollateral) verificationCollateral() {}
func (*ModelCollateral) verificationCollateral()   {}

func (o *VerificationOptions) useCollateral(a Attestation, nonce string, gateway bool) (*VerificationOptions, error) {
	if o.CPU.Intel != nil || o.CPU.AMD != nil || o.GPU.NVIDIA != nil {
		return nil, failure("input.invalid", errors.New("collateral conflicts with custom CPU or GPU verification"))
	}
	if gateway {
		c, ok := o.Collateral.(*GatewayCollateral)
		if !ok || c == nil || c.CPU == nil {
			return nil, failure("input.invalid", errors.New("missing Gateway CPU collateral"))
		}
		o.CPU.Intel = c.CPU.localQuote
		return nil, nil
	}
	c, ok := o.Collateral.(*ModelCollateral)
	if !ok || c == nil || c.CPU == nil {
		return nil, failure("input.invalid", errors.New("missing model CPU collateral"))
	}
	o.CPU.Intel = c.CPU.localQuote
	amd, _ := c.CPU.(*AMDSNPCollateral)
	o.CPU.AMD = amd.localSNPReport
	o.GPU.NVIDIA = func(_ context.Context, payload string) error {
		if c.GPU == nil {
			return failure("input.invalid", errors.New("missing GPU collateral"))
		}
		return c.GPU.verifyPayload(payload, nonce)
	}
	if c.ComposeManager == nil {
		return nil, nil
	}
	if a.ComposeManagerAttestation == nil {
		return nil, failure("input.invalid", errors.New("missing Compose Manager report"))
	}
	return &VerificationOptions{Policy: o.Policy, CPU: CPUVerifiers{Intel: c.ComposeManager.localQuote}}, nil
}
