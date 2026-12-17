// Package snptdxverifier verifies dstack evidence with the shared SNP/TDX verifier.
package snptdxverifier

import "context"

type Prepared struct {
	Kind, Quote string
	ChainPath   string `json:"chain_path"`
	CRLPath     string `json:"crl_path"`
	VCEKPath    string `json:"vcek_path"`
}

type Measurements struct {
	AppID                string `json:"app_id"`
	MRKMS                string `json:"mr_kms"`
	InstanceID           string `json:"instance_id"`
	SNPLaunchMeasurement string `json:"snp_launch_measurement"`
	OSImageHash          string `json:"os_image_hash"`
	ComposeHash          string `json:"compose_hash"`
}

func Prepare(ctx context.Context, attestation string) (Prepared, error) {
	var proof Prepared
	err := run(ctx, map[string]string{"op": "prepare", "attestation": attestation}, &proof)
	return proof, err
}

func VerifySNPReport(ctx context.Context, attestation string, collateral Collateral[string], now int64) (map[string]string, error) {
	var claims map[string]string
	req := map[string]any{
		"op": "verify_snp_report", "attestation": attestation, "now": now,
		"crl": collateral.CRL,
	}
	if collateral.VCEK != "" || collateral.Chain != "" {
		req["vcek"], req["chain"] = collateral.VCEK, collateral.Chain
	}
	err := run(ctx, req, &claims)
	return claims, err
}

func VerifyDeployment(ctx context.Context, attestation, compose string, claims map[string]string) (Measurements, error) {
	var measured Measurements
	err := run(ctx, map[string]any{
		"op": "verify_deployment", "attestation": attestation,
		"app_compose": compose, "claims": claims,
	}, &measured)
	return measured, err
}
