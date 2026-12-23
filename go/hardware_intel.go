package nearai

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/nearai/inference-sdk/go/internal/dcap"
)

func fetchIntelCollateral(ctx context.Context, encoded, pccsURL string) (*IntelTDXCollateral, error) {
	if pccsURL == "" {
		pccsURL = dcap.IntelPCSURL
	}
	if err := validateVerifierURL(pccsURL, "pccsURL", false); err != nil {
		return nil, err
	}
	_, quote, err := parseQuote(ctx, encoded)
	if err != nil {
		return nil, err
	}
	raw, _, err := downloadIntelCollateral(ctx, pccsURL, quote)
	if err != nil {
		return nil, &Error{Code: "quote.collateral_unavailable", Retryable: true, Cause: err}
	}
	return raw, nil
}

type collateralKey struct {
	url      string
	tee      uint32
	embedded bool
	digest   [32]byte
}

type intelCache struct {
	verifiedCache[collateralKey, *dcap.QuoteCollateralV3]
}

// DCAP attaches the PCK chain to the collateral. For encrypted PPID quotes,
// limit reuse to the exact quote.
func intelCollateralKey(url string, q *dcap.Quote, raw []byte) collateralKey {
	embedded := q.CertType == 5 && q.CertChainPEM != ""
	if embedded {
		raw = []byte(q.CertChainPEM)
	}
	return collateralKey{url, q.Header.TeeType, embedded, sha256.Sum256(raw)}
}

// CreateDefaultIntelCPUVerifier uses DCAP QVL's Intel production root and PCCS
// collateral. Omit the base URL to use Intel's official PCS endpoint.
// Collateral requests honor context cancellation.
func CreateDefaultIntelCPUVerifier(url ...string) IntelCPUVerifier {
	pccsURL, err := verifierOption(url, "pccsURL")
	if err != nil {
		return func(context.Context, string) (QuoteVerificationResult, error) {
			return QuoteVerificationResult{}, err
		}
	}
	if pccsURL == "" {
		pccsURL = dcap.IntelPCSURL
	}
	var intelCollateral intelCache
	return func(ctx context.Context, encoded string) (QuoteVerificationResult, error) {
		var result QuoteVerificationResult
		if err := validateVerifierURL(pccsURL, "pccsURL", false); err != nil {
			return result, err
		}
		raw, q, e := parseQuote(ctx, encoded)
		if e != nil {
			return result, e
		}
		collateral, e := intelCollateral.get(ctx, intelCollateralKey(pccsURL, q, raw), func() (*dcap.QuoteCollateralV3, error) {
			_, decoded, err := downloadIntelCollateral(ctx, pccsURL, q)
			return decoded, err
		})
		if e != nil {
			return result, &Error{Code: "quote.collateral_unavailable", Retryable: true, Cause: e}
		}
		if e = ctx.Err(); e != nil {
			return result, e
		}
		verified, e := intelCollateral.verify(ctx, raw, collateral, uint64(time.Now().Unix()))
		if e != nil {
			return result, quoteFailure("verifier_error", e)
		}
		return quoteResult(ctx, verified)
	}
}

func quoteFailure(reason string, cause error) error {
	return &Error{Code: "quote.verification_failed", Details: map[string]any{"reason": reason}, Cause: cause}
}

func parseQuote(ctx context.Context, encoded string) ([]byte, *dcap.Quote, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	raw, err := unhex(encoded)
	if err != nil {
		return nil, nil, quoteFailure("invalid_encoding", err)
	}
	parsed, err := dcap.ParseQuoteContext(ctx, raw)
	if err != nil {
		return nil, nil, quoteFailure("invalid_quote", err)
	}
	return raw, parsed, nil
}

func verifyWithCollateral(ctx context.Context, raw []byte, collateral *dcap.QuoteCollateralV3) (QuoteVerificationResult, error) {
	var result QuoteVerificationResult
	if e := ctx.Err(); e != nil {
		return result, e
	}
	verified, e := dcap.VerifyContext(ctx, raw, collateral, uint64(time.Now().Unix()))
	if e != nil {
		return result, quoteFailure("verifier_error", e)
	}
	return quoteResult(ctx, verified)
}

func quoteResult(ctx context.Context, verified *dcap.VerifiedReport) (QuoteVerificationResult, error) {
	report := verified.Report
	if (report.Type != "TD10" && report.Type != "TD15" && report.Type != "TD15Ex") || len(report.TdAttributes) != 8 {
		return QuoteVerificationResult{}, detail("quote.unsupported_report_type", "expected", "TD10")
	}
	return QuoteVerificationResult{
		TCBStatus:    verified.Status,
		AdvisoryIDs:  verified.AdvisoryIDs,
		DebugEnabled: report.TdAttributes[0]&1 != 0,
		ReportData:   report.ReportData,
		MRConfigID:   report.MrConfigID,
		BootMeasurements: TDXBootMeasurements{
			MRTD: report.MrTD, RTMR0: report.RTMR0, RTMR1: report.RTMR1, RTMR2: report.RTMR2,
		},
		RTMR3: report.RTMR3,
	}, ctx.Err()
}

func (intelCollateral *intelCache) verify(ctx context.Context, raw []byte, entry download[collateralKey, *dcap.QuoteCollateralV3], now uint64) (*dcap.VerifiedReport, error) {
	result, err := dcap.VerifyContext(ctx, raw, entry.value, now)
	if err == nil {
		intelCollateral.remember(entry)
	} else if strings.Contains(strings.ToLower(err.Error()), "expired") {
		intelCollateral.evict(entry)
	}
	return result, err
}

// Intel's PCK, CRL, TCB and QE requests share a deadline. Retry individual
// downloads before decoding, never the quote verification itself.
func downloadIntelCollateral(ctx context.Context, pccsURL string, quote *dcap.Quote) (*IntelTDXCollateral, *dcap.QuoteCollateralV3, error) {
	ctx, cancel := context.WithTimeout(ctx, materialTimeout)
	defer cancel()
	client := &http.Client{CheckRedirect: noMaterialRedirect}
	raw, err := dcap.GetCollateral(pccsURL, quote, func(target string) (IntelPCSResponse, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return IntelPCSResponse{}, err
		}
		resp, body, err := fetchVerificationMaterial(client, req, 16<<20)
		if err != nil {
			return IntelPCSResponse{}, err
		}
		if resp.StatusCode != http.StatusOK {
			return IntelPCSResponse{}, fmt.Errorf("Intel PCS returned HTTP %d", resp.StatusCode)
		}
		// Retain only the headers needed to replay verification offline.
		headers := make(http.Header)
		for name, values := range resp.Header {
			switch strings.ToLower(name) {
			case "sgx-pck-certificate-issuer-chain", "sgx-tcbm", "sgx-pck-crl-issuer-chain",
				"sgx-tcb-info-issuer-chain", "tcb-info-issuer-chain", "sgx-enclave-identity-issuer-chain":
				headers[http.CanonicalHeaderKey(name)] = values
			}
		}
		return IntelPCSResponse{Body: body, Headers: headers}, nil
	})
	if err != nil {
		return nil, nil, err
	}
	materials := (*IntelTDXCollateral)(raw)
	decoded, err := materials.decode(quote)
	return materials, decoded, err
}
