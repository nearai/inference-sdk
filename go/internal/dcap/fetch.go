package dcap

import (
	"context"
	"fmt"
	"net/http"

	"github.com/nearai/inference-sdk/go/internal/httpretry"
)

// GetCollateral fetches collateral from a PCCS server for a given quote.
func GetCollateral(ctx context.Context, pccsURL string, q *Quote) (*QuoteCollateralV3, error) {
	ctx, cancel := context.WithTimeout(ctx, httpretry.VerificationTimeout)
	defer cancel()
	if pccsURL == "" {
		return nil, fmt.Errorf("dcap: empty PCCS URL input")
	}
	if q == nil {
		return nil, fmt.Errorf("dcap: missing parsed quote")
	}

	client := &http.Client{
		Transport:     contextTransport{ctx},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	// Get PCK certificate chain
	var pckChain string
	var err error
	switch {
	case q.CertType == 5:
		// cert_type 5: PCK cert chain is embedded in the quote
		pckChain = q.CertChainPEM
	case q.CertType == 2 || q.CertType == 3:
		// cert_type 2/3: fetch PCK cert from PCCS using encrypted PPID
		if q.CertPCESVN == nil {
			return nil, fmt.Errorf("dcap: cert_type %d but missing encrypted PPID params", q.CertType)
		}
		pckChain, err = fetchPCKCertificate(client, pccsURL, q)
		if err != nil {
			return nil, fmt.Errorf("dcap: failed to fetch PCK certificate: %w", err)
		}
	default:
		return nil, fmt.Errorf("dcap: unsupported cert_type %d", q.CertType)
	}

	// Extract FMSPC and CA from the PCK certificate chain
	fmspc, ca, err := extractFMSPCAndCA(pckChain)
	if err != nil {
		return nil, fmt.Errorf("dcap: failed to extract FMSPC/CA: %w", err)
	}

	isSGX := q.QuoteType == "SGX"
	coll, err := getCollateralForFMSPC(client, pccsURL, fmspc, ca, isSGX)
	if err != nil {
		return nil, err
	}

	// Attach the PCK certificate chain for offline verification
	coll.PCKCertificateChain = pckChain
	return coll, nil
}

// Every collateral GET and retry shares the quote deadline.
type contextTransport struct{ ctx context.Context }

func (t contextTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return httpretry.Verification(t.ctx, func() (*http.Response, error) { return http.DefaultTransport.RoundTrip(r.Clone(t.ctx)) })
}
