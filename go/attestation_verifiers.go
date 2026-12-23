package nearai

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

func verifierOption[T any](values []T, field string) (T, error) {
	var zero T
	switch len(values) {
	case 0:
		return zero, nil
	case 1:
		return values[0], nil
	default:
		return zero, detail("api.invalid_input", "field", field)
	}
}

func validateVerifierURL(raw, field string, allowQuery bool) error {
	invalid := func() error {
		return &Error{Code: "input.invalid", Details: map[string]any{"field": field, "reason": "invalid_url"}}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") ||
		strings.ContainsAny(raw, "#\\") || strings.IndexFunc(raw, unicode.IsSpace) >= 0 || (!allowQuery && strings.Contains(raw, "?")) {
		return invalid()
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return invalid()
		}
	}
	return nil
}

// configureClientVerifiers gives each client its own material caches. Share the
// default Intel verifier across roles without promoting a role-specific override.
func configureClientVerifiers(gateway *GatewayVerificationOptions, model *ModelVerificationOptions) {
	var intel IntelCPUVerifier
	defaultIntel := func() IntelCPUVerifier {
		if intel == nil {
			intel = CreateDefaultIntelCPUVerifier()
		}
		return intel
	}
	if gateway.Collateral == nil && gateway.configuredIntel() == nil {
		gateway.CPU.Intel = defaultIntel()
	}
	if model.Collateral != nil {
		return
	}
	model.applyLegacyVerifiers()
	if model.CPU.Intel == nil {
		model.CPU.Intel = defaultIntel()
	}
	if model.CPU.AMD == nil {
		model.CPU.AMD = CreateDefaultAMDCPUVerifier()
	}
	if model.GPU.NVIDIA == nil {
		model.GPU.NVIDIA = CreateDefaultNVIDIAGPUVerifier()
	}
}

func (o GatewayVerificationOptions) intelVerifier() (IntelCPUVerifier, error) {
	if o.Collateral == nil {
		return o.configuredIntel(), nil
	}
	if o.configuredIntel() != nil || o.CPU.AMD != nil {
		return nil, invalidCollateral("collateral", errors.New("collateral conflicts with custom CPU verification"))
	}
	if o.Collateral.CPU == nil {
		return nil, invalidCollateral("collateral", errors.New("missing Gateway CPU collateral"))
	}
	return o.Collateral.CPU.localQuote, nil
}

func (o *ModelVerificationOptions) useCollateral(a Attestation, nonce string) (*ModelVerificationOptions, error) {
	if o.CPU.Intel != nil || o.CPU.AMD != nil || o.GPU.NVIDIA != nil {
		return nil, invalidCollateral("collateral", errors.New("collateral conflicts with custom CPU or GPU verification"))
	}
	c, ok := o.Collateral.(*ModelCollateral)
	if !ok || c == nil || c.CPU == nil {
		return nil, invalidCollateral("collateral", errors.New("missing model CPU collateral"))
	}
	o.CPU.Intel = c.CPU.localQuote
	amd, _ := c.CPU.(*AMDSNPCollateral)
	o.CPU.AMD = amd.localSNPReport
	o.GPU.NVIDIA = func(_ context.Context, payload string) error {
		if c.GPU == nil {
			return invalidCollateral("collateral.gpu", errors.New("missing GPU collateral"))
		}
		return c.GPU.verifyPayload(payload, nonce)
	}
	if c.ComposeManager == nil {
		return nil, nil
	}
	if a.ComposeManagerAttestation == nil {
		return nil, invalidCollateral("attestation.composeManagerAttestation", errors.New("missing Compose Manager report"))
	}
	return &ModelVerificationOptions{Policy: o.Policy, CPU: CPUVerifiers{Intel: c.ComposeManager.localQuote}}, nil
}
