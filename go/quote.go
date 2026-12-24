package nearai

import (
	"context"
	"crypto/sha256"
	"strings"
	"time"

	dcap "github.com/nearai/inference-sdk/go/internal/dcap"
)

type collateralKey struct {
	url      string
	tee      uint32
	embedded bool
	digest   [32]byte
}

var intelCollateral verifiedCache[collateralKey, *dcap.QuoteCollateralV3]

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
			return dcap.GetCollateral(ctx, pccsURL, q)
		})
		if e != nil {
			return result, &Error{Code: "quote.collateral_unavailable", Retryable: true, Cause: e}
		}
		if e = ctx.Err(); e != nil {
			return result, e
		}
		verified, e := verifyIntelCollateral(ctx, raw, collateral, uint64(time.Now().Unix()))
		if e != nil {
			return result, failure("quote.verification_failed", e)
		}
		return quoteResult(ctx, verified)
	}
}

func parseQuote(ctx context.Context, encoded string) ([]byte, *dcap.Quote, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	raw, err := unhex(encoded)
	if err != nil {
		return nil, nil, failure("quote.verification_failed", err)
	}
	parsed, err := dcap.ParseQuoteContext(ctx, raw)
	if err != nil {
		return nil, nil, failure("quote.verification_failed", err)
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
		return result, failure("quote.verification_failed", e)
	}
	return quoteResult(ctx, verified)
}

func quoteResult(ctx context.Context, verified *dcap.VerifiedReport) (QuoteVerificationResult, error) {
	report := verified.Report
	if (report.Type != "TD10" && report.Type != "TD15" && report.Type != "TD15Ex") || len(report.TdAttributes) != 8 {
		return QuoteVerificationResult{}, failure("quote.unsupported_report_type", nil)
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

func verifyIntelCollateral(ctx context.Context, raw []byte, entry download[collateralKey, *dcap.QuoteCollateralV3], now uint64) (*dcap.VerifiedReport, error) {
	result, err := dcap.VerifyContext(ctx, raw, entry.value, now)
	if err == nil {
		intelCollateral.remember(entry)
	} else if strings.Contains(strings.ToLower(err.Error()), "expired") {
		intelCollateral.evict(entry)
	}
	return result, err
}
