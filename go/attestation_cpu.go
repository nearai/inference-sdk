package nearai

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

func cpuVerificationError(err error) error {
	var sdk *Error
	if errors.As(err, &sdk) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return quoteFailure("verifier_error", err)
}

func verifyQuote(ctx context.Context, intelQuote string, verifier IntelCPUVerifier, accepted []string) (QuoteVerificationResult, error) {
	if verifier == nil {
		verifier = CreateDefaultIntelCPUVerifier()
	}
	q, e := verifier(ctx, intelQuote)
	if e != nil {
		return QuoteVerificationResult{}, cpuVerificationError(e)
	}
	knownStatuses := []string{
		"Unknown",
		"UpToDate",
		"OutOfDate",
		"Revoked",
		"ConfigurationNeeded",
		"SWHardeningNeeded",
		"ConfigurationAndSWHardeningNeeded",
		"OutOfDateConfigurationNeeded",
		"TDRelaunchAdvised",
		"TDRelaunchAdvisedConfigurationNeeded",
	}
	if !slices.Contains(knownStatuses, q.TCBStatus) {
		return QuoteVerificationResult{}, &Error{Code: "quote.invalid_result", Details: map[string]any{
			"path": "quote.tcbStatus", "expected": "supported TCB status", "actual": q.TCBStatus,
		}}
	}
	if len(q.MRConfigID) != 48 {
		return QuoteVerificationResult{}, invalidQuoteLength("quote.mrConfigId", 48, len(q.MRConfigID))
	}
	if len(q.RTMR3) != 48 {
		return QuoteVerificationResult{}, invalidQuoteLength("quote.rtMr3", 48, len(q.RTMR3))
	}
	if q.DebugEnabled {
		return QuoteVerificationResult{}, failure("policy.debug_enabled", nil)
	}
	if err := requireTCBStatus(q, accepted); err != nil {
		return QuoteVerificationResult{}, err
	}
	if len(q.ReportData) != 64 {
		return QuoteVerificationResult{}, reportDataLengthError("quoteReportData", len(q.ReportData))
	}
	return q, nil
}

func invalidQuoteLength(path string, expected, actual int) error {
	return &Error{Code: "quote.invalid_result", Details: map[string]any{
		"path": path, "expected": fmt.Sprintf("%d bytes", expected), "actual": fmt.Sprintf("%d bytes", actual),
	}}
}

func requireTCBStatus(q QuoteVerificationResult, statuses []string) error {
	if statuses == nil {
		statuses = []string{"UpToDate", "OutOfDate", "TDRelaunchAdvised"}
	}
	if !slices.Contains(statuses, q.TCBStatus) {
		return &Error{Code: "policy.tcb_status_not_allowed", Details: map[string]any{
			"actual": q.TCBStatus, "accepted": slices.Clone(statuses), "advisoryIds": append([]string{}, q.AdvisoryIDs...),
		}}
	}
	return nil
}
