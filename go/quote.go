package nearai

import (
	"context"
	"time"

	dcap "github.com/nearai/inference-sdk/go/internal/dcap"
)

// CreateTDXQuoteVerifier uses DCAP QVL's Intel production root and fresh PCCS
// collateral. An empty base URL selects Intel's official PCS endpoint.
// Collateral requests honor context cancellation.
func CreateTDXQuoteVerifier(pccsURL string) QuoteVerifier {
	if pccsURL == "" {
		pccsURL = dcap.IntelPCSURL
	}
	return func(ctx context.Context, encoded string) (QuoteVerificationResult, error) {
		var result QuoteVerificationResult
		raw, q, e := parseQuote(ctx, encoded)
		if e != nil {
			return result, e
		}
		collateral, e := dcap.GetCollateral(ctx, pccsURL, q)
		if e != nil {
			return result, &Error{Code: "quote.collateral_unavailable", Retryable: true, Cause: e}
		}
		return verifyWithCollateral(ctx, raw, collateral)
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
		BootMeasurements: TDXBootMeasurements{
			MRTD: report.MrTD, RTMR0: report.RTMR0, RTMR1: report.RTMR1, RTMR2: report.RTMR2,
		},
		RTMR3: report.RTMR3,
	}, ctx.Err()
}
