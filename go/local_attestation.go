package nearai

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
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

func (r IntelPCSResponse) issuer(names ...string) (string, error) {
	for key, values := range r.Headers {
		for _, name := range names {
			if strings.EqualFold(key, name) && len(values) > 0 {
				return url.PathUnescape(values[0])
			}
		}
	}
	return "", fmt.Errorf("missing %s", names[0])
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

func (m IntelTDXCollateral) decode() (*dcap.QuoteCollateralV3, error) {
	pck, err := m.PCKCRL.issuer("SGX-PCK-CRL-Issuer-Chain")
	if err != nil {
		return nil, err
	}
	tcb, err := m.TCBInfo.issuer("TCB-Info-Issuer-Chain", "SGX-TCB-Info-Issuer-Chain")
	if err != nil {
		return nil, err
	}
	qe, err := m.QEIdentity.issuer("SGX-Enclave-Identity-Issuer-Chain")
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
		chain, err := cert.issuer("SGX-PCK-Certificate-Issuer-Chain")
		if err != nil {
			return nil, err
		}
		c.PCKCertificateChain = strings.TrimSpace(string(cert.Body)) + "\n" + chain
	}
	return c, nil
}

func (m *IntelVerificationMaterials) localQuote(ctx context.Context, encoded string) (QuoteVerificationResult, error) {
	if m == nil {
		return QuoteVerificationResult{}, failure("input.invalid", errors.New("missing CPU materials"))
	}
	collateral, err := m.Collateral.decode()
	if err != nil {
		return QuoteVerificationResult{}, failure("input.invalid", err)
	}
	quote, err := unhex(encoded)
	if err != nil {
		return QuoteVerificationResult{}, failure("quote.verification_failed", err)
	}
	return verifyWithCollateral(ctx, quote, collateral)
}

type GPUVerificationMaterials interface{ verifyNonce(string) error }

type NvidiaVerificationMaterials struct {
	AttestationJWT string
	// TrustedJWKS is the JSON body obtained independently from a trusted NVIDIA key source.
	TrustedJWKS json.RawMessage
}

func (m *NvidiaVerificationMaterials) verifyNonce(nonce string) error {
	if m == nil {
		return failure("input.invalid", errors.New("missing GPU materials"))
	}
	return verifyNrasJWT(m.AttestationJWT, m.TrustedJWKS, nonce)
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
	options := VerificationOptions{Policy: policy, QuoteVerifier: materials.CPU.localQuote, GPUVerifier: func(context.Context, string) error {
		if materials.GPU == nil {
			return failure("input.invalid", errors.New("missing GPU materials"))
		}
		return materials.GPU.verifyNonce(b.Nonce)
	}}
	var managerOptions *VerificationOptions
	if materials.ComposeManager != nil {
		managerOptions = &VerificationOptions{Policy: policy, QuoteVerifier: materials.ComposeManager.localQuote}
	}
	return verifyModelAttestation(ctx, a, b, options, managerOptions)
}
