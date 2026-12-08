package nearai

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/nearai/inference-sdk/go/internal/dstack"
)

func verifyModelHardware(ctx context.Context, model Attestation, options VerificationOptions) (QuoteVerificationResult, RuntimeMeasurements, error) {
	var quote QuoteVerificationResult
	var measurements RuntimeMeasurements
	req := map[string]any{"op": "prepare", "attestation": model.DstackAttestation, "app_compose": model.AppCompose}
	var proof struct {
		Kind, Quote string
		Chain       string `json:"chain_path"`
		Data        string `json:"report_data"`
		CRL         string `json:"crl_path"`
		VCEK        string `json:"vcek_path"`
	}
	if err := dstack.Evaluate(ctx, req, &proof); err != nil {
		return quote, measurements, failure("quote.verification_failed", err)
	}
	var err error
	if proof.Kind == "tdx" {
		quote, err = verifyQuote(ctx, proof.Quote, options)
		if err != nil {
			return quote, measurements, err
		}
		req["op"] = "verify_tdx"
		req["report_data"] = hex.EncodeToString(quote.ReportData)
		req["mr_config_id"] = hex.EncodeToString(quote.MRConfigID)
		req["rtmr3"] = hex.EncodeToString(quote.RTMR3)
	} else {
		if options.Policy.SNP == nil {
			return quote, measurements, failure("policy.snp_policy_required", nil)
		}
		quote.TCBStatus = "UpToDate"
		if accepted := options.Policy.AcceptedTCBStatuses; accepted != nil && !slices.Contains(accepted, quote.TCBStatus) {
			return quote, measurements, detail("policy.tcb_status_not_allowed", "actual", quote.TCBStatus)
		}
		req["op"], req["policy"], req["now"] = "verify_snp", options.Policy.SNP, time.Now().Unix()
		for name, path := range map[string]string{"crl": proof.CRL, "vcek": proof.VCEK, "chain": proof.Chain} {
			if path == "" {
				continue
			}
			req[name], err = snpCollateral(ctx, path)
			if err != nil {
				return quote, measurements, &Error{Code: "quote.collateral_unavailable", Retryable: true, Cause: err}
			}
		}
		quote.ReportData, err = hex.DecodeString(proof.Data)
		if err != nil {
			return quote, measurements, err
		}
	}
	var measured struct {
		OS      string `json:"os_image_hash"`
		Compose string `json:"compose_hash"`
	}
	if err := dstack.Evaluate(ctx, req, &measured); err != nil {
		var check *dstack.CheckFailure
		if errors.As(err, &check) {
			return quote, measurements, failure(check.Code, check)
		}
		return quote, measurements, failure("quote.verification_failed", err)
	}
	return quote, RuntimeMeasurements{OSImageHash: measured.OS, ComposeHash: measured.Compose}, nil
}

func snpCollateral(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://kdsintf.amd.com"+path, nil)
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
