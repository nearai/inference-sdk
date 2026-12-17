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
		if options.Collateral != nil {
			return quote, measurements, failure("input.invalid", errors.New("Intel collateral cannot verify SNP evidence"))
		}
		quote.TCBStatus = "UpToDate"
		if accepted := options.Policy.AcceptedTCBStatuses; accepted != nil && !slices.Contains(accepted, quote.TCBStatus) {
			return quote, measurements, detail("policy.tcb_status_not_allowed", "actual", quote.TCBStatus)
		}
		group, fetchCtx := errgroup.WithContext(ctx)
		var crl, vcek, chain kdsEntry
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
			return quote, measurements, &Error{Code: "quote.collateral_unavailable", Retryable: true, Cause: err}
		}
		req := map[string]any{"op": "verify_snp_report", "attestation": model.DstackAttestation, "now": time.Now().Unix()}
		req["crl"] = crl.value
		if proof.VCEKPath != "" {
			req["vcek"], req["chain"] = vcek.value, chain.value
		}
		if err := wasm.RunSNPTDX(ctx, req, &claims); err != nil {
			amdKDS.evictExpiredCRL(crl, err)
			return quote, measurements, failure("quote.verification_failed", err)
		}
		amdKDS.cacheVerified(crl, vcek, chain)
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
