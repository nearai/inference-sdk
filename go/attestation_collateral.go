package nearai

import (
	"context"
	"errors"

	"github.com/nearai/inference-sdk/go/internal/snp_tdx_verifier"
	"golang.org/x/sync/errgroup"
)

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
		return "", invalidCollateral("collateral.cpu", errors.New("expected TDX evidence"))
	}
	return proof.Quote, nil
}

// CollateralOptions overrides the vendor endpoints used to prepare offline evidence.
// JWKSURL must identify an independently trusted NVIDIA signing-key source.
type CollateralOptions struct {
	PCCSURL string
	KDSURL  string
	NRASURL string
	JWKSURL string
}

func checkCollateralBinding(a Attestation, b ClientBinding) error {
	_, err := verifyReportedNonce(a.Nonce, b.Nonce, "attestationNonce")
	return err
}

// FetchGatewayCollateral prepares the materials for VerifyGatewayAttestation.
// The returned materials alone do not authenticate the Gateway.
func FetchGatewayCollateral(ctx context.Context, a Attestation, b ClientBinding, options ...CollateralOptions) (*GatewayCollateral, error) {
	if err := checkCollateralBinding(a, b); err != nil {
		return nil, err
	}
	o, err := verifierOption(options, "CollateralOptions")
	if err != nil {
		return nil, err
	}
	cpu, err := fetchIntelCollateral(ctx, a.IntelQuote, o.PCCSURL)
	if err != nil {
		return nil, err
	}
	return &GatewayCollateral{CPU: cpu}, nil
}

// FetchModelCollateral prepares CPU, Compose Manager and GPU materials for
// VerifyModelAttestation. Check every reported nonce before contacting a vendor.
func FetchModelCollateral(ctx context.Context, a Attestation, b ClientBinding, options ...CollateralOptions) (*ModelCollateral, error) {
	if err := checkCollateralBinding(a, b); err != nil {
		return nil, err
	}
	manager := a.ComposeManagerAttestation
	if manager != nil {
		if _, err := verifyReportedNonce(manager.Nonce, b.Nonce, "composeManagerAttestation"); err != nil {
			return nil, err
		}
	}
	if a.NvidiaPayload != nil {
		if err := verifyGPUChallenge(*a.NvidiaPayload, b.Nonce); err != nil {
			return nil, err
		}
	}
	o, err := verifierOption(options, "CollateralOptions")
	if err != nil {
		return nil, err
	}
	proof, err := prepareModel(ctx, a)
	if err != nil {
		return nil, err
	}
	var out ModelCollateral
	group, ctx := errgroup.WithContext(ctx)
	group.Go(func() error {
		var err error
		if proof.Kind == "tdx" {
			out.CPU, err = fetchIntelCollateral(ctx, proof.Quote, o.PCCSURL)
		} else {
			out.CPU, err = fetchAMDCollateral(ctx, proof.SNPReport, o.KDSURL)
		}
		return err
	})
	if manager != nil {
		group.Go(func() error {
			var err error
			out.ComposeManager, err = fetchIntelCollateral(ctx, manager.IntelQuote, o.PCCSURL)
			return err
		})
	}
	if a.NvidiaPayload != nil {
		group.Go(func() error {
			gpu := newNvidiaVerifier(DefaultNVIDIAGPUVerifierOptions{NRASURL: o.NRASURL, JWKSURL: o.JWKSURL})
			var err error
			out.GPU, err = gpu.fetch(ctx, *a.NvidiaPayload)
			return err
		})
	}
	if err := group.Wait(); err != nil {
		return nil, err
	}
	return &out, nil
}

// CPUCollateral selects the CPU verification implementation.
type CPUCollateral interface {
	localQuote(context.Context, string) (QuoteVerificationResult, error)
}

func invalidCollateral(field string, cause error) error {
	return &Error{Code: "input.invalid", Details: map[string]any{
		"field": field, "reason": "invalid_collateral",
	}, Cause: cause}
}

type GPUCollateral interface {
	verifyPayload(payload, nonce string) error
}

type GatewayCollateral struct {
	CPU CPUCollateral
}

type ModelCollateral struct {
	CPU            CPUCollateral
	GPU            GPUCollateral
	ComposeManager CPUCollateral
}

// VerificationCollateral selects caller-supplied evidence for one report.
type VerificationCollateral interface {
	verificationCollateral()
}

func (*GatewayCollateral) verificationCollateral() {}
func (*ModelCollateral) verificationCollateral()   {}
