package nearai

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	"github.com/nearai/inference-sdk/go/internal/snp_tdx_verifier"
)

func verifyModelHardware(ctx context.Context, model Attestation, options VerificationOptions) (QuoteVerificationResult, RuntimeMeasurements, error) {
	var quote QuoteVerificationResult
	var measurements RuntimeMeasurements
	proof, err := snptdxverifier.Prepare(ctx, model.DstackAttestation)
	if err != nil {
		return quote, measurements, failure("quote.verification_failed", err)
	}
	var claims map[string]string
	if proof.Kind == "tdx" {
		quote, err = verifyQuote(ctx, proof.Quote, options)
		if err != nil {
			return quote, measurements, err
		}
		claims = map[string]string{
			"kind":         "tdx",
			"report_data":  hex.EncodeToString(quote.ReportData),
			"mr_config_id": hex.EncodeToString(quote.MRConfigID),
			"rtmr3":        hex.EncodeToString(quote.RTMR3),
		}
	} else {
		quote.TCBStatus = "UpToDate"
		if accepted := options.Policy.AcceptedTCBStatuses; accepted != nil && !slices.Contains(accepted, quote.TCBStatus) {
			return quote, measurements, detail("policy.tcb_status_not_allowed", "actual", quote.TCBStatus)
		}
		entries, err := snptdxverifier.GetCollateral(ctx, amdKDSAPIURL, proof, amdKDS.fetch)
		if err != nil {
			return quote, measurements, &Error{Code: "quote.collateral_unavailable", Retryable: true, Cause: err}
		}
		collateral := snptdxverifier.Collateral[string]{
			CRL: entries.CRL.value, VCEK: entries.VCEK.value, Chain: entries.Chain.value,
		}
		claims, err = snptdxverifier.VerifySNPReport(ctx, model.DstackAttestation, collateral, time.Now().Unix())
		if err != nil {
			amdKDS.evictExpiredCRL(entries.CRL, err)
			return quote, measurements, failure("quote.verification_failed", err)
		}
		amdKDS.cacheVerified(entries.CRL, entries.VCEK, entries.Chain)
		quote.ReportData, err = hex.DecodeString(claims["report_data"])
		if err != nil {
			return quote, measurements, err
		}
	}
	measured, err := snptdxverifier.VerifyDeployment(ctx, model.DstackAttestation, model.AppCompose, claims)
	if err != nil {
		var check *snptdxverifier.CheckFailure
		if errors.As(err, &check) {
			return quote, measurements, failure(check.Code, check)
		}
		return quote, measurements, failure("quote.verification_failed", err)
	}
	return quote, RuntimeMeasurements{
		SNPLaunchMeasurement: measured.SNPLaunchMeasurement,
		OSImageHash:          measured.OSImageHash,
		ComposeHash:          measured.ComposeHash,
	}, nil
}
