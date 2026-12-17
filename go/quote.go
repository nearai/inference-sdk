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

// CreateTDXQuoteVerifier uses DCAP QVL's Intel production root and PCCS
// collateral. An empty base URL selects Intel's official PCS endpoint.
// Collateral requests honor context cancellation.
func CreateTDXQuoteVerifier(pccsURL string) QuoteVerifier {
	if pccsURL == "" {
		pccsURL = dcap.IntelPCSURL
	}
	return func(ctx context.Context, encoded string) (QuoteVerificationResult, error) {
		var result QuoteVerificationResult
		if e := ctx.Err(); e != nil {
			return result, e
		}
		raw, e := unhex(encoded)
		if e != nil {
			return result, failure("quote.verification_failed", e)
		}
		q, e := dcap.ParseQuoteContext(ctx, raw)
		if e != nil {
			return result, failure("quote.verification_failed", e)
		}
		collateral, e := intelCollateral.get(ctx, intelCollateralKey(pccsURL, q, raw), func() (*dcap.QuoteCollateralV3, error) {
			return dcap.GetCollateral(ctx, pccsURL, raw)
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
		report := verified.Report
		if (report.Type != "TD10" && report.Type != "TD15" && report.Type != "TD15Ex") || len(report.TdAttributes) != 8 {
			return result, failure("quote.unsupported_report_type", nil)
		}
		return QuoteVerificationResult{
			TCBStatus:    verified.Status,
			AdvisoryIDs:  verified.AdvisoryIDs,
			DebugEnabled: report.TdAttributes[0]&1 != 0,
			ReportData:   report.ReportData,
			MRConfigID:   report.MrConfigID,
			RTMR3:        report.RTMR3,
		}, ctx.Err()
	}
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
