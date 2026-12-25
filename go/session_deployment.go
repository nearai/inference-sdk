package nearai

import (
	"context"
	"time"
)

// VerifyOptions controls how VerifyDeployment uses cached verification data.
type VerifyOptions struct {
	// Refresh this model's attestation and the online Golden catalog when enabled.
	ForceRefresh bool
}

type AttestationVerificationResult struct {
	GoldenMeasurements *GoldenMeasurementsResult
	Gateway            *VerifiedAttestation
	Models             []VerifiedAttestation
	// ModelKey is the selected model routing and encryption key, if available.
	ModelKey *ModelKey
	// OHTTPKeyConfig is the authenticated configuration when OHTTP is enabled.
	OHTTPKeyConfig []byte
	VerifiedAt     time.Time
}

type pendingSession struct {
	done  chan struct{}
	value *session
	err   error
}

func (c *inference) loadSession(ctx context.Context, model string, forceRefresh bool) (*session, bool, error) {
	if err := validateModelPath(model); err != nil {
		return nil, false, err
	}
	if e := ctx.Err(); e != nil {
		return nil, false, e
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, false, failure("api.client_closed", nil)
	}
	if s := c.sessions[model]; !forceRefresh && s != nil && time.Now().Before(s.expires) {
		c.mu.Unlock()
		s, err := c.reuseSession(ctx, s)
		return s, true, err
	}
	p := c.pending[model]
	joined := p != nil
	if !joined {
		p = &pendingSession{done: make(chan struct{})}
		c.pending[model] = p
		c.wg.Add(1)
		go c.refreshSession(model, p)
	}
	c.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, false, ctx.Err()
	case <-c.ctx.Done():
		return nil, false, failure("api.client_closed", nil)
	case <-p.done:
		if joined && p.err == nil {
			s, err := c.reuseSession(ctx, p.value)
			return s, false, err
		}
		return p.value, false, p.err
	}
}

func (c *inference) reuseSession(ctx context.Context, s *session) (*session, error) {
	// Without TLS binding an encrypted PQ call needs fresh Gateway
	// evidence. Reuse only its model candidates, with their original TTL.
	if !c.options.DisableTLSBinding || !c.options.SigningAlgo.isMLDSA() || c.options.ModelKeyMode != "ephemeral" {
		return s, nil
	}
	ctx, cancel := withClientLifetime(ctx, c.ctx)
	defer cancel()
	fresh, err := c.authenticateGateway(ctx)
	if err != nil {
		return nil, err
	}
	view := *s
	view.api, view.transport, view.result.Gateway = fresh.api, fresh.transport, fresh.result.Gateway
	return &view, nil
}

func (c *inference) refreshSession(model string, p *pendingSession) {
	defer c.wg.Done()
	ctx, cancel := context.WithTimeout(c.ctx, 2*time.Minute)
	defer cancel()
	started := time.Now()
	s, e := c.createSession(ctx, model)
	c.mu.Lock()
	defer c.mu.Unlock()
	p.value, p.err = s, e
	delete(c.pending, model)
	// Reports without a routing key can serve Messages. Recheck them on
	// the next call so pinning endpoints can recover as soon as a key appears.
	if e == nil && !c.closed && c.attestationTTL > 0 && !s.missingRoutingKey() {
		c.prune(time.Now())
		s.expires = time.Now().Add(c.attestationTTL)
		if c.options.SigningAlgo.isMLDSA() {
			s.expires = started.Add(c.attestationTTL)
		}
		c.sessions[model] = s
	}
	close(p.done)
}

// VerifyDeployment checks a deployment without sending a prompt or retaining a session.
func VerifyDeployment(ctx context.Context, model string, o VerifyDeploymentOptions, options ...VerifyOptions) (AttestationVerificationResult, error) {
	c, err := newInference(InferenceOptions{
		ClientOptions: o.ClientOptions, MaxRetries: o.MaxRetries, SigningAlgo: o.SigningAlgo,
		ModelKeyMode: o.ModelKeyMode, OHTTP: o.OHTTP, DisableTLSBinding: o.DisableTLSBinding,
		GatewayVerification: o.GatewayVerification, ModelVerification: o.ModelVerification,
		GoldenMeasurements: o.GoldenMeasurements,
	})
	if err != nil {
		return AttestationVerificationResult{}, err
	}
	defer c.Close()
	return c.verifyDeployment(ctx, model, options...)
}

// VerifyDeployment checks the configured policy and caches evidence for later requests.
func (c *InferenceClient) VerifyDeployment(ctx context.Context, model string, options ...VerifyOptions) (AttestationVerificationResult, error) {
	return c.verifyDeployment(ctx, model, options...)
}

func (c *inference) verifyDeployment(ctx context.Context, model string, options ...VerifyOptions) (AttestationVerificationResult, error) {
	if len(options) > 1 {
		return AttestationVerificationResult{}, detail("api.invalid_input", "field", "VerifyOptions")
	}
	forceRefresh := len(options) == 1 && options[0].ForceRefresh
	s, summary, err := c.verifiedSession(ctx, model, forceRefresh, true)
	if err != nil {
		return AttestationVerificationResult{}, err
	}
	result := cloneResult(s.evidence())
	result.ModelKey = s.modelKey()
	result.GoldenMeasurements = summary
	return result, nil
}

func (c *inference) sessionForRequest(ctx context.Context, model string, endpoint inferenceEndpoint) (*session, error) {
	if c.retryCount(ctx) < 0 {
		return nil, detail("api.invalid_input", "field", "MaxRetries")
	}
	s, _, err := c.verifiedSession(ctx, model, false, endpoint.pinModelKey)
	return s, err
}

// Authenticate the complete session before starting Golden. A cached mismatch
// can renew evidence once, independently of the verifier's catalog refresh.
func (c *inference) verifiedSession(ctx context.Context, model string, forceRefresh, requireKey bool) (*session, *GoldenMeasurementsResult, error) {
	load := func(force bool) (*session, bool, error) {
		s, cached, err := c.loadSession(ctx, model, force)
		if err == nil && requireKey && s.missingRoutingKey() {
			return nil, false, withEvidence(failure("e2ee.model_public_key_required", nil), s.result)
		}
		return s, cached, err
	}
	s, cached, err := load(forceRefresh)
	verifier := c.options.GoldenMeasurements
	if err != nil || verifier == nil {
		return s, nil, err
	}
	ctx, cancel := withClientLifetime(ctx, c.ctx)
	defer cancel()
	check := func(current *session, options GoldenVerificationOptions) (*GoldenMeasurementsResult, error) {
		evidence := cloneResult(current.evidence())
		if evidence.Gateway == nil {
			return nil, goldenError("invalid_evidence")
		}
		return VerifyGoldenMeasurements(ctx, *evidence.Gateway, evidence.Models, verifier, options)
	}
	summary, err := check(s, GoldenVerificationOptions{ForceRefresh: forceRefresh})
	if cached && goldenRefreshFor(err).attestations {
		s, _, err = load(true)
		if err != nil {
			return nil, nil, err
		}
		summary, err = check(s, GoldenVerificationOptions{IsRetry: true})
	}
	if err != nil {
		return nil, nil, withEvidence(err, s.evidence())
	}
	return s, summary, nil
}
