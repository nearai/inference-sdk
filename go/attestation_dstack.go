package nearai

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/nearai/inference-sdk/go/internal/snp_tdx_verifier"
)

func verifyDstackDeployment(appCompose string, log json.RawMessage, q QuoteVerificationResult) (runtimeEvidence, error) {
	compose := sha256.Sum256([]byte(appCompose))
	measurements, err := replayEvents(log, q.RTMR3)
	if err != nil {
		return runtimeEvidence{}, err
	}
	if q.MRConfigID[0] != 1 {
		return runtimeEvidence{}, &Error{Code: "measurement.mrconfigid_invalid", Details: map[string]any{
			"reason": "unsupported_version", "version": int(q.MRConfigID[0]),
		}}
	}
	if !bytes.Equal(q.MRConfigID[1:33], compose[:]) ||
		(measurements.ComposeHash != nil && !sameHex(*measurements.ComposeHash, hex.EncodeToString(compose[:]))) {
		return runtimeEvidence{}, failure("measurement.app_compose_mrconfigid_mismatch", nil)
	}
	return measurements, nil
}

func prepareModel(ctx context.Context, model Attestation) (snptdxverifier.Prepared, error) {
	if model.DstackAttestation == "" {
		return snptdxverifier.Prepared{Kind: "tdx", Quote: model.IntelQuote}, nil
	}
	proof, err := snptdxverifier.Prepare(ctx, model.DstackAttestation)
	if err != nil {
		return snptdxverifier.Prepared{}, failure("quote.verification_failed", err)
	}
	return proof, nil
}

// Retain absent boot events separately from events with empty payloads until
// the model and Compose Manager have been compared.
type runtimeEvidence snptdxverifier.Measurements

func (m runtimeEvidence) measurements() RuntimeMeasurements {
	value := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	return RuntimeMeasurements{
		AppID: value(m.AppID), MRKMS: value(m.MRKMS), OSImageHash: value(m.OSImageHash),
		InstanceID: m.InstanceID, SNPLaunchMeasurement: m.SNPLaunchMeasurement, ComposeHash: value(m.ComposeHash),
	}
}

func verifyModelHardware(ctx context.Context, model Attestation, options ModelVerificationOptions) (QuoteVerificationResult, runtimeEvidence, error) {
	var quote QuoteVerificationResult
	var measurements runtimeEvidence
	proof, err := prepareModel(ctx, model)
	if err != nil {
		return quote, measurements, err
	}
	var claims map[string]string
	if proof.Kind == "tdx" {
		quote, err = verifyQuote(ctx, proof.Quote, options.CPU.Intel, options.Policy.AcceptedTCBStatuses)
		if err != nil {
			return quote, measurements, err
		}
		if model.DstackAttestation == "" {
			events, err := verifyDstackDeployment(model.AppCompose, model.EventLog, quote)
			return quote, events, err
		}
		claims = map[string]string{
			"kind":         "tdx",
			"report_data":  hex.EncodeToString(quote.ReportData),
			"mr_config_id": hex.EncodeToString(quote.MRConfigID),
			"rtmr3":        hex.EncodeToString(quote.RTMR3),
		}
	} else {
		quote.TCBStatus = "UpToDate"
		if err := requireTCBStatus(quote, options.Policy.AcceptedTCBStatuses); err != nil {
			return quote, measurements, err
		}
		verifier := options.CPU.AMD
		if verifier == nil {
			verifier = CreateDefaultAMDCPUVerifier()
		}
		result, err := verifier(ctx, SNPReportEvidence(proof.SNPReport))
		if err != nil {
			return quote, measurements, cpuVerificationError(err)
		}
		if len(result.ReportData) != 64 {
			return quote, measurements, invalidQuoteLength("reportData", 64, len(result.ReportData))
		}
		if len(result.HostData) != 32 {
			return quote, measurements, invalidQuoteLength("hostData", 32, len(result.HostData))
		}
		if len(result.Measurement) != 48 {
			return quote, measurements, invalidQuoteLength("measurement", 48, len(result.Measurement))
		}
		quote.ReportData = result.ReportData
		claims = map[string]string{
			"kind":        "sev-snp",
			"report_data": hex.EncodeToString(result.ReportData),
			"host_data":   hex.EncodeToString(result.HostData),
			"measurement": hex.EncodeToString(result.Measurement),
		}
	}
	measured, err := snptdxverifier.VerifyDeployment(ctx, model.DstackAttestation, model.AppCompose, claims)
	if err != nil {
		var check *snptdxverifier.CheckFailure
		if errors.As(err, &check) {
			details := map[string]any{"reason": check.Reason}
			if check.Code == "binding.report_data_mismatch" {
				details = map[string]any{"source": "dstackAttestation"}
			}
			return quote, measurements, &Error{Code: check.Code, Details: details, Cause: check}
		}
		return quote, measurements, failure("quote.verification_failed", err)
	}
	return quote, runtimeEvidence(measured), nil
}
