package nearai

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/nearai/inference-sdk/go/internal/wasm"
	"golang.org/x/sync/errgroup"
)

func verifyModelHardware(ctx context.Context, model Attestation, options VerificationOptions) (QuoteVerificationResult, RuntimeMeasurements, error) {
	var quote QuoteVerificationResult
	var measurements RuntimeMeasurements
	req := map[string]any{"op": "prepare", "attestation": model.DstackAttestation}
	var proof struct {
		Kind, Quote string
		ChainPath   string `json:"chain_path"`
		CRLPath     string `json:"crl_path"`
		VCEKPath    string `json:"vcek_path"`
	}
	if err := wasm.RunSNPTDX(ctx, req, &proof); err != nil {
		return quote, measurements, failure("quote.verification_failed", err)
	}
	var claims map[string]string
	var err error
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
		group, fetchCtx := errgroup.WithContext(ctx)
		var crl, vcek, chain string
		fetch := func(path string, dst *string) {
			if path == "" {
				return
			}
			group.Go(func() error {
				value, err := fetchSNPCollateral(fetchCtx, path)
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
		req["op"], req["now"] = "verify_snp_report", time.Now().Unix()
		req["crl"] = crl
		if proof.VCEKPath != "" {
			req["vcek"], req["chain"] = vcek, chain
		}
		if err := wasm.RunSNPTDX(ctx, req, &claims); err != nil {
			return quote, measurements, failure("quote.verification_failed", err)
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

func fetchSNPCollateral(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, amdKDSAPIURL+path, nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("AMD KDS returned %s", response.Status)
	}
	body, err := readBounded(response.Body, 1<<20)
	return hex.EncodeToString(body), err
}
