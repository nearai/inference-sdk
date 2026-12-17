package nearai

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"time"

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
	return AMDSNPCollateralParams{CRLPath: proof.CRLPath, VCEKPath: proof.VCEKPath, ChainPath: proof.ChainPath}, nil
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

func verifySNPReport(ctx context.Context, attestation string, proof snptdxverifier.Prepared, supplied VerificationCollateral, now func() time.Time) (map[string]string, error) {
	var entries snptdxverifier.Collateral[kdsEntry]
	var collateral snptdxverifier.Collateral[string]
	if supplied != nil {
		model, ok := supplied.(*ModelCollateral)
		if !ok || model == nil {
			return nil, failure("input.invalid", errors.New("expected model collateral"))
		}
		data, _ := model.CPU.(*AMDSNPCollateral)
		detached := proof.VCEKPath != ""
		if data == nil || len(data.CRL) == 0 ||
			(detached && (len(data.VCEK) == 0 || len(data.Chain) == 0)) ||
			(!detached && (data.VCEK != nil || data.Chain != nil)) {
			return nil, failure("input.invalid", errors.New("invalid AMD SNP collateral"))
		}
		collateral = snptdxverifier.Collateral[string]{
			CRL:   hex.EncodeToString(data.CRL),
			VCEK:  hex.EncodeToString(data.VCEK),
			Chain: hex.EncodeToString(data.Chain),
		}
	} else {
		var err error
		entries, err = snptdxverifier.GetCollateral(ctx, amdKDSAPIURL, proof, amdKDS.fetch)
		if err != nil {
			return nil, &Error{Code: "quote.collateral_unavailable", Retryable: true, Cause: err}
		}
		collateral = snptdxverifier.Collateral[string]{
			CRL: entries.CRL.value, VCEK: entries.VCEK.value, Chain: entries.Chain.value,
		}
	}
	claims, err := snptdxverifier.VerifySNPReport(ctx, attestation, collateral, now().Unix())
	if err != nil {
		if supplied == nil {
			amdKDS.evictExpiredCRL(entries.CRL, err)
		}
		return nil, failure("quote.verification_failed", err)
	}
	if supplied == nil {
		amdKDS.cacheVerified(entries.CRL, entries.VCEK, entries.Chain)
	}
	return claims, nil
}

func verifyModelHardware(ctx context.Context, model Attestation, options VerificationOptions) (QuoteVerificationResult, RuntimeMeasurements, error) {
	var quote QuoteVerificationResult
	var measurements RuntimeMeasurements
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
		claims, err = verifySNPReport(ctx, model.DstackAttestation, proof, options.Collateral, time.Now)
		if err != nil {
			return quote, measurements, err
		}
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
		AppID: measured.AppID, MRKMS: measured.MRKMS, InstanceID: measured.InstanceID,
		SNPLaunchMeasurement: measured.SNPLaunchMeasurement,
		OSImageHash:          measured.OSImageHash,
		ComposeHash:          measured.ComposeHash,
	}, nil
}
