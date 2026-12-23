package nearai

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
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
type IntelPCSResponse = dcap.PCSResponse

type IntelTDXCollateral dcap.RawCollateral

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
		return QuoteVerificationResult{}, invalidCollateral("collateral.cpu", errors.New("missing CPU collateral"))
	}
	quote, parsed, err := parseQuote(ctx, encoded)
	if err != nil {
		return QuoteVerificationResult{}, err
	}
	collateral, err := m.decode(parsed)
	if err != nil {
		return QuoteVerificationResult{}, invalidCollateral("collateral.cpu.collateral", err)
	}
	return verifyWithCollateral(ctx, quote, collateral)
}
