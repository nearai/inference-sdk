package nearai

import (
	"context"
	"errors"
)

// GoldenVerificationOptions describes a single deployment check. Wrappers should
// pass both flags through to the verifier they invoke.
type GoldenVerificationOptions struct {
	// ForceRefresh bypasses a cached online catalog.
	ForceRefresh bool
	// IsRetry marks the second check with renewed attestation evidence.
	IsRetry bool
}

// GoldenMeasurementsVerifier checks authenticated Gateway and model evidence.
// Return a non-nil result on success or an error to reject the deployment.
type GoldenMeasurementsVerifier interface {
	Verify(ctx context.Context, gateway VerifiedAttestation, models []VerifiedAttestation, options ...GoldenVerificationOptions) (*GoldenMeasurementsResult, error)
}

// GoldenMeasurementsVerifierFunc adapts a function to a GoldenMeasurementsVerifier.
type GoldenMeasurementsVerifierFunc func(context.Context, VerifiedAttestation, []VerifiedAttestation) (*GoldenMeasurementsResult, error)

func (f GoldenMeasurementsVerifierFunc) Verify(ctx context.Context, gateway VerifiedAttestation, models []VerifiedAttestation, options ...GoldenVerificationOptions) (*GoldenMeasurementsResult, error) {
	if f == nil {
		return nil, detail("api.invalid_input", "field", "GoldenMeasurements")
	}
	if _, err := verifierOption(options, "GoldenVerificationOptions"); err != nil {
		return nil, err
	}
	if err := requireGoldenEvidence(gateway, models); err != nil {
		return nil, err
	}
	return f(ctx, gateway, models)
}

// GoldenMeasurementsVerifierWithOptionsFunc adapts a callback that handles refresh and retry flags.
type GoldenMeasurementsVerifierWithOptionsFunc func(context.Context, VerifiedAttestation, []VerifiedAttestation, GoldenVerificationOptions) (*GoldenMeasurementsResult, error)

func (f GoldenMeasurementsVerifierWithOptionsFunc) Verify(ctx context.Context, gateway VerifiedAttestation, models []VerifiedAttestation, options ...GoldenVerificationOptions) (*GoldenMeasurementsResult, error) {
	if f == nil {
		return nil, detail("api.invalid_input", "field", "GoldenMeasurements")
	}
	if err := requireGoldenEvidence(gateway, models); err != nil {
		return nil, err
	}
	o, err := verifierOption(options, "GoldenVerificationOptions")
	if err != nil {
		return nil, err
	}
	return f(ctx, gateway, models, o)
}

// VerifyGoldenMeasurements checks the results of VerifyGatewayAttestation and
// VerifyModelAttestation. Pass nil for the latest production catalog, a
// *GoldenMeasurementsCatalog for offline matching or a reusable verifier.
func VerifyGoldenMeasurements(ctx context.Context, gateway VerifiedAttestation, models []VerifiedAttestation, verifier GoldenMeasurementsVerifier, options ...GoldenVerificationOptions) (*GoldenMeasurementsResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := requireGoldenEvidence(gateway, models); err != nil {
		return nil, err
	}
	o, err := verifierOption(options, "GoldenVerificationOptions")
	if err != nil {
		return nil, err
	}
	if verifier == nil {
		v, err := newGoldenVerifier()
		if err != nil {
			return nil, err
		}
		return v.verify(ctx, ctx, gateway, models, o)
	}
	result, err := verifier.Verify(ctx, gateway, models, o)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, goldenError("invalid_result")
	}
	return result, nil
}

// Verify checks the supplied reports using only the signed catalog and local Compose files.
func (g *GoldenMeasurementsCatalog) Verify(ctx context.Context, gateway VerifiedAttestation, models []VerifiedAttestation, options ...GoldenVerificationOptions) (*GoldenMeasurementsResult, error) {
	return (&goldenVerifier{fixed: g}).Verify(ctx, gateway, models, options...)
}

// CreateDefaultGoldenMeasurementsVerifier returns a reusable verifier for the
// latest production release. Pass one options value to configure it.
// Calls share the catalog cache and downloaded Compose files.
func CreateDefaultGoldenMeasurementsVerifier(options ...GoldenMeasurementsOptions) (GoldenMeasurementsVerifier, error) {
	v, err := newGoldenVerifier(options...)
	if err != nil {
		return nil, err
	}
	return v, nil
}

func (g *goldenVerifier) Verify(ctx context.Context, gateway VerifiedAttestation, models []VerifiedAttestation, options ...GoldenVerificationOptions) (*GoldenMeasurementsResult, error) {
	// A canceled caller must not abort another caller's shared download.
	o, err := verifierOption(options, "GoldenVerificationOptions")
	if err != nil {
		return nil, err
	}
	return g.verify(ctx, context.WithoutCancel(ctx), gateway, models, o)
}

func (g *goldenVerifier) verify(ctx, shared context.Context, gateway VerifiedAttestation, models []VerifiedAttestation, options GoldenVerificationOptions) (*GoldenMeasurementsResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := requireGoldenEvidence(gateway, models); err != nil {
		return nil, err
	}
	catalog, cached, err := g.get(ctx, shared, options.ForceRefresh)
	if err != nil {
		return nil, err
	}
	result, err := catalog.match(ctx, shared, gateway, models)
	if !cached || options.IsRetry || !goldenRefreshFor(err).catalog {
		return result, err
	}
	fresh, _, err := g.get(ctx, shared, true)
	if err != nil {
		return nil, err
	}
	return fresh.match(ctx, shared, gateway, models)
}

type goldenRefresh struct {
	catalog, attestations bool
}

func goldenRefreshFor(err error) goldenRefresh {
	var e *Error
	if !errors.As(err, &e) || e.Code != "policy.golden_measurements" {
		return goldenRefresh{}
	}
	switch e.Details["reason"] {
	case "keys", "os_image", "shape", "image", "compose_file":
		return goldenRefresh{catalog: true, attestations: true}
	case "instance_binding", "missing_manager", "invalid_evidence":
		return goldenRefresh{attestations: true}
	}
	return goldenRefresh{}
}
