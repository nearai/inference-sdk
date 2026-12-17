package nearai

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	"github.com/nearai/inference-sdk/go/internal/wasm"
	"golang.org/x/sync/errgroup"
)

type modelProof struct {
	Kind, Quote string
	ChainPath   string `json:"chain_path"`
	CRLPath     string `json:"crl_path"`
	VCEKPath    string `json:"vcek_path"`
}

func prepareModel(ctx context.Context, model Attestation) (modelProof, error) {
	if model.DstackAttestation == "" {
		return modelProof{Kind: "tdx", Quote: model.IntelQuote}, nil
	}
	var proof modelProof
	req := map[string]any{"op": "prepare", "attestation": model.DstackAttestation}
	if err := wasm.RunSNPTDX(ctx, req, &proof); err != nil {
		return modelProof{}, failure("quote.verification_failed", err)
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

func verifySNPReport(ctx context.Context, attestation string, proof modelProof, supplied VerificationCollateral, now func() time.Time) (map[string]string, error) {
	var crl, vcek, chain kdsEntry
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
		crl.value = hex.EncodeToString(data.CRL)
		vcek.value = hex.EncodeToString(data.VCEK)
		chain.value = hex.EncodeToString(data.Chain)
	} else {
		group, fetchCtx := errgroup.WithContext(ctx)
		fetch := func(path string, dst *kdsEntry) {
			if path == "" {
				return
			}
			group.Go(func() error {
				value, err := amdKDS.fetch(fetchCtx, amdKDSAPIURL+path)
				*dst = value
				return err
			})
		}
		fetch(proof.CRLPath, &crl)
		fetch(proof.VCEKPath, &vcek)
		fetch(proof.ChainPath, &chain)
		if err := group.Wait(); err != nil {
			return nil, &Error{Code: "quote.collateral_unavailable", Retryable: true, Cause: err}
		}
	}
	req := map[string]any{"op": "verify_snp_report", "attestation": attestation, "now": now().Unix(), "crl": crl.value}
	if proof.VCEKPath != "" {
		req["vcek"], req["chain"] = vcek.value, chain.value
	}
	var claims map[string]string
	if err := wasm.RunSNPTDX(ctx, req, &claims); err != nil {
		if supplied == nil {
			amdKDS.evictExpiredCRL(crl, err)
		}
		return nil, failure("quote.verification_failed", err)
	}
	if supplied == nil {
		amdKDS.cacheVerified(crl, vcek, chain)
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
	var measured struct {
		SNPLaunchMeasurement string `json:"snp_launch_measurement"`
		OSImageHash          string `json:"os_image_hash"`
		ComposeHash          string `json:"compose_hash"`
	}
	deployment := map[string]any{
		"op":          "verify_deployment",
		"attestation": model.DstackAttestation,
		"app_compose": model.AppCompose,
		"claims":      claims,
	}
	if err := wasm.RunSNPTDX(ctx, deployment, &measured); err != nil {
		var check *wasm.CheckFailure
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
