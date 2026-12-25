package nearai

import (
	"context"
	"math/rand/v2"
	"net/http"
	"time"
)

func (c *clientState) createSession(ctx context.Context, model string) (*session, error) {
	s, err := c.authenticateGateway(ctx)
	if err != nil {
		return nil, err
	}
	err = c.collectModels(ctx, model, s)
	s.result.VerifiedAt = time.Now()
	if err != nil {
		return nil, withEvidence(err, s.result)
	}
	s.selected = selectModelAttestation(s, c.options, rand.IntN)
	if s.missingRoutingKey() && !s.hasModelSigner(c.options.SigningAlgo) {
		return nil, withEvidence(failure("e2ee.model_public_key_required", nil), s.result)
	}
	return s, nil
}

func (c *clientState) authenticateGateway(ctx context.Context) (*session, error) {
	o := c.options
	fetched, err := c.api.fetchGatewayAttestation(ctx, o.SigningAlgo, "", o.DisableTLSBinding)
	if err != nil {
		return nil, err
	}
	checks := o.GatewayVerification
	checks.Policy.Deployment = nil
	verified, err := VerifyGatewayAttestation(ctx, fetched.Attestation, fetched.ClientBinding, checks)
	if err != nil {
		return nil, err
	}
	if verified.Signer.SigningAlgo != o.SigningAlgo {
		return nil, failure("signature.signer_mismatch", nil)
	}
	if err := checkDeployment(ctx, o.GatewayVerification.Policy.Deployment, "", verified.Deployment); err != nil {
		return nil, err
	}
	s, err := c.connectGateway(&verified, fetched.OHTTPAttestation)
	if err != nil {
		return nil, withEvidence(err, AttestationVerificationResult{Gateway: &verified, VerifiedAt: time.Now()})
	}
	return s, nil
}

func (c *clientState) connectGateway(verified *VerifiedAttestation, ohttp *OHTTPAttestation) (*session, error) {
	api := c.api
	if !c.options.DisableTLSBinding {
		var err error
		api, err = c.pinnedAPI(verified.SPKIFingerprint)
		if err != nil {
			return nil, err
		}
	}
	s := &session{api: api, transport: api.transport()}
	s.result.Gateway = verified
	if !c.options.OHTTP {
		return s, nil
	}
	if ohttp == nil {
		return nil, failure("ohttp.attestation_required", nil)
	}
	config, err := VerifyOHTTPKeyConfig(*ohttp, verified.Signer)
	if err != nil {
		return nil, err
	}
	s.transport, err = NewOHTTPTransport(config, c.BaseURL(), s.transport, headerNames(api.headers))
	if err != nil {
		return nil, err
	}
	s.result.OHTTPKeyConfig = config
	return s, nil
}

type session struct {
	retiredKeys []string
	result      AttestationVerificationResult
	selected    *VerifiedAttestation
	api         *cloudAPI
	transport   http.RoundTripper
	expires     time.Time
}

// Only the selected PQ replica is public evidence and subject to Golden.
func (s *session) evidence() AttestationVerificationResult {
	result := s.result
	if s.selected != nil && s.selected.Signer.SigningAlgo.isMLDSA() {
		result.Models = []VerifiedAttestation{*s.selected}
	}
	return result
}

func (s *session) missingRoutingKey() bool {
	return len(s.result.Models) > 0 && s.selected == nil
}

func (s *session) hasModelSigner(algo SigningAlgo) bool {
	for _, report := range s.result.Models {
		if report.Signer.SigningAlgo == algo {
			return true
		}
	}
	return false
}

func (s *session) modelKey() *ModelKey {
	if s.selected == nil {
		return nil
	}
	mode := s.selected.Report.KeyMode
	if mode == "" {
		mode = "standard"
	}
	key := &ModelKey{SigningAlgo: s.selected.Signer.SigningAlgo, PublicKey: s.selected.SigningPublicKey, KeyMode: mode}
	if key.SigningAlgo.isMLDSA() {
		key.EncryptionPublicKey = s.selected.Report.EncryptionPublicKey
		key.ModelKeyID = s.selected.ModelKeyID
	}
	return key
}

func (c *clientState) invalidateSession(model string, s *session) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if current := c.sessions[model]; current != nil && current.result.Gateway == s.result.Gateway {
		delete(c.sessions, model)
	}
}
