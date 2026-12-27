package nearai

import (
	"context"
	"errors"
	"math/rand/v2"
	"slices"
)

func (o InferenceOptions) requiresModelEvidence() bool {
	p := o.ModelVerification.Policy
	hasPolicy := p.AcceptedTCBStatuses != nil || p.RequireGPUEvidence || p.Deployment != nil
	return o.E2EE || o.ModelKeyMode == "ephemeral" || o.GoldenMeasurements != nil || hasPolicy || o.hasLegacyModelPolicy()
}

func (c *clientState) collectModels(ctx context.Context, model string, s *session) error {
	o := c.options
	if o.SigningAlgo.isMLDSA() {
		if o.ModelKeyMode == "" {
			return nil
		}
	} else {
		metadata, err := s.api.modelAttestationCapabilities(ctx, model)
		if err != nil {
			return err
		}
		if !SupportsNearModelAttestation(metadata) {
			if o.requiresModelEvidence() {
				return failure("policy.model_attestation_required", nil)
			}
			return nil
		}
	}
	fetched, err := s.api.fetchModelAttestations(ctx, model, ModelAttestationFetchOptions{SigningAlgo: o.SigningAlgo, KeyMode: o.ModelKeyMode})
	if err != nil {
		return err
	}
	if len(fetched.Attestations) == 0 {
		return failure("policy.model_attestation_required", nil)
	}
	var rejection, collateralErr error
	for _, report := range fetched.Attestations {
		verified, err := o.verifyCandidate(ctx, model, report, fetched.ClientBinding)
		if err == nil {
			s.result.Models = append(s.result.Models, verified)
			continue
		}
		if o.ModelKeyMode != "ephemeral" {
			return err
		}
		// Missing PQ collateral is a fallback, never a reason to hide a rejection.
		var sdk *Error
		if o.SigningAlgo.isMLDSA() && errors.As(err, &sdk) && sdk.Code == "quote.collateral_unavailable" && sdk.Retryable {
			if collateralErr == nil {
				collateralErr = err
			}
		} else if rejection == nil {
			rejection = err
		}
	}
	if len(s.result.Models) == 0 {
		if rejection != nil {
			return rejection
		}
		return collateralErr
	}
	return nil
}

func (o InferenceOptions) verifyCandidate(ctx context.Context, model string, report Attestation, binding ClientBinding) (VerifiedAttestation, error) {
	checks := o.ModelVerification
	checks.Policy.Deployment = nil
	o.applyLegacyModelPolicy(model, &checks)
	verified, err := VerifyModelAttestation(ctx, report, binding, checks)
	if err != nil {
		return VerifiedAttestation{}, err
	}
	if err := checkDeployment(ctx, o.ModelVerification.Policy.Deployment, model, verified.Deployment); err != nil {
		return VerifiedAttestation{}, err
	}
	return verified, nil
}

func (a *VerifiedAttestation) routingKey() string {
	if a.Signer.SigningAlgo.isMLDSA() {
		return a.ModelKeyID
	}
	return a.SigningPublicKey
}

func selectModelAttestation(s *session, o InferenceOptions, choose func(int) int) *VerifiedAttestation {
	var eligible []*VerifiedAttestation
	for i := range s.result.Models {
		candidate := &s.result.Models[i]
		if candidate.Signer.SigningAlgo != o.SigningAlgo || candidate.routingKey() == "" {
			continue
		}
		if slices.Contains(s.retiredKeys, candidate.routingKey()) {
			continue
		}
		eligible = append(eligible, candidate)
	}

	if len(eligible) == 0 {
		return nil
	}
	if o.ModelKeyMode == "ephemeral" && len(eligible) > 1 {
		return eligible[choose(len(eligible))]
	}
	return eligible[0]
}

func (c *clientState) rejectKey(model string, s *session) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if current := c.sessions[model]; current == nil || current.selected != s.selected || s.selected == nil {
		return
	}
	next := *s
	next.retiredKeys = append(append([]string(nil), s.retiredKeys...), s.selected.routingKey())
	next.selected = selectModelAttestation(&next, c.options, rand.IntN)
	if next.selected == nil {
		delete(c.sessions, model)
		return
	}
	c.sessions[model] = &next
}
