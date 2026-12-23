// Package snptdxverifier verifies dstack evidence with the shared SNP/TDX verifier.
package snptdxverifier

import (
	"context"
	"encoding/hex"
)

type Prepared struct {
	Kind, Quote string
	SNPReport
}

type SNPReport struct {
	Report    []byte
	CertChain [][]byte
}

type CollateralPaths struct {
	CRLPath   string `json:"crl_path"`
	VCEKPath  string `json:"vcek_path"`
	ChainPath string `json:"chain_path"`
}

type Measurements struct {
	AppID                *string `json:"app_id"`
	MRKMS                *string `json:"mr_kms"`
	InstanceID           string  `json:"instance_id"`
	SNPLaunchMeasurement string  `json:"snp_launch_measurement"`
	OSImageHash          *string `json:"os_image_hash"`
	ComposeHash          *string `json:"compose_hash"`
}

func Prepare(ctx context.Context, attestation string) (Prepared, error) {
	var raw struct {
		Kind, Quote, Report string
		CertChain           []string `json:"cert_chain"`
	}
	if err := run(ctx, map[string]string{"op": "prepare", "attestation": attestation}, &raw); err != nil {
		return Prepared{}, err
	}
	proof := Prepared{Kind: raw.Kind, Quote: raw.Quote}
	if proof.Kind == "sev-snp" {
		var err error
		if proof.Report, err = hex.DecodeString(raw.Report); err != nil {
			return Prepared{}, err
		}
		proof.CertChain = make([][]byte, len(raw.CertChain))
		for i, cert := range raw.CertChain {
			if proof.CertChain[i], err = hex.DecodeString(cert); err != nil {
				return Prepared{}, err
			}
		}
	}
	return proof, nil
}

func (report SNPReport) request(op string) map[string]any {
	chain := make([]string, len(report.CertChain))
	for i, cert := range report.CertChain {
		chain[i] = hex.EncodeToString(cert)
	}
	return map[string]any{"op": op, "report": hex.EncodeToString(report.Report), "cert_chain": chain}
}

func SNPCollateralPaths(ctx context.Context, report SNPReport) (CollateralPaths, error) {
	var paths CollateralPaths
	err := run(ctx, report.request("snp_collateral_paths"), &paths)
	return paths, err
}

func VerifySNPReport(ctx context.Context, report SNPReport, collateral Collateral[string], now int64) (map[string]string, error) {
	var claims map[string]string
	req := report.request("verify_snp_report")
	req["crl"], req["now"] = collateral.CRL, now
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
