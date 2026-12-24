package nearai

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"

	"github.com/nearai/inference-sdk/go/internal/snp_tdx_verifier"
)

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

// AMDSNPCollateralParams contains KDS paths relative to the trusted AMD endpoint.
// VCEKPath and ChainPath are empty when certificates are embedded.
type AMDSNPCollateralParams struct {
	CRLPath, VCEKPath, ChainPath string
}

type CPUCollateralParams interface{ cpuCollateralParams() }

func (IntelCollateralParams) cpuCollateralParams()  {}
func (AMDSNPCollateralParams) cpuCollateralParams() {}

type ModelCollateralParams struct {
	CPU            CPUCollateralParams
	ComposeManager *IntelCollateralParams
}

// ParseModelCPUCollateralParams reads CPU lookup inputs without parsing the manager quote.
func ParseModelCPUCollateralParams(ctx context.Context, model Attestation) (CPUCollateralParams, error) {
	proof, err := prepareModel(ctx, model)
	if err != nil {
		return nil, err
	}
	if proof.Kind == "tdx" {
		return ParseIntelCollateralParams(proof.Quote)
	}
	paths, err := snptdxverifier.SNPCollateralPaths(ctx, proof.SNPReport)
	if err != nil {
		return nil, failure("quote.verification_failed", err)
	}
	return AMDSNPCollateralParams(paths), nil
}

// ParseModelCollateralParams reads unverified lookup inputs without fetching collateral.
func ParseModelCollateralParams(ctx context.Context, model Attestation) (ModelCollateralParams, error) {
	cpu, err := ParseModelCPUCollateralParams(ctx, model)
	if err != nil {
		return ModelCollateralParams{}, err
	}
	params := ModelCollateralParams{CPU: cpu}
	if manager := model.ComposeManagerAttestation; manager != nil {
		lookup, err := ParseIntelCollateralParams(manager.IntelQuote)
		if err != nil {
			return ModelCollateralParams{}, err
		}
		params.ComposeManager = &lookup
	}
	return params, nil
}

// ModelIntelQuote reads the unverified TDX quote for Intel collateral lookup.
func ModelIntelQuote(ctx context.Context, model Attestation) (string, error) {
	proof, err := prepareModel(ctx, model)
	if err != nil {
		return "", err
	}
	if proof.Kind != "tdx" {
		return "", failure("input.invalid", errors.New("expected TDX evidence"))
	}
	return proof.Quote, nil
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
		InstanceID: m.InstanceID, SNPLaunchMeasurement: m.SNPLaunchMeasurement, ComposeHash: m.ComposeHash,
	}
}

func verifyModelHardware(ctx context.Context, model Attestation, options VerificationOptions) (QuoteVerificationResult, runtimeEvidence, error) {
	var quote QuoteVerificationResult
	var measurements runtimeEvidence
	proof, err := prepareModel(ctx, model)
	if err != nil {
		return quote, measurements, err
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
		verifier := options.CPU.AMD
		if verifier == nil {
			verifier = CreateDefaultAMDCPUVerifier()
		}
		result, err := verifier(ctx, SNPReportEvidence(proof.SNPReport))
		if err != nil {
			return quote, measurements, cpuVerificationError(err)
		}
		if len(result.ReportData) != 64 || len(result.HostData) != 32 || len(result.Measurement) != 48 {
			return quote, measurements, failure("quote.invalid_result", nil)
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
			if check.Code == "measurement.rtmr3_mismatch" {
				return quote, measurements, &Error{Code: check.Code, Details: map[string]any{"reason": check.Reason}, Cause: check}
			}
			return quote, measurements, failure(check.Code, check)
		}
		return quote, measurements, failure("quote.verification_failed", err)
	}
	return quote, runtimeEvidence(measured), nil
}
