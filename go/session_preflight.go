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
	ModelKey *E2EEModelKey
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
		return s, true, nil
	}
	p := c.pending[model]
	if p == nil {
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
		return p.value, false, p.err
	}
}

func (c *inference) refreshSession(model string, p *pendingSession) {
	defer c.wg.Done()
	ctx, cancel := context.WithTimeout(c.ctx, 2*time.Minute)
	defer cancel()
	s, e := c.createSession(ctx, model)
	c.mu.Lock()
	defer c.mu.Unlock()
	p.value, p.err = s, e
	delete(c.pending, model)
	if e == nil && !c.closed && c.attestationTTL > 0 {
		c.prune(time.Now())
		s.expires = time.Now().Add(c.attestationTTL)
		c.sessions[model] = s
	}
	close(p.done)
}

// VerifyDeployment checks a deployment without sending a prompt or retaining a session.
func VerifyDeployment(ctx context.Context, model string, o PreflightOptions, options ...VerifyOptions) (AttestationVerificationResult, error) {
	c, err := newInference(InferenceOptions{
		ClientOptions: o.ClientOptions, MaxRetries: o.MaxRetries, SigningAlgo: o.SigningAlgo,
		E2EE: o.E2EE, E2EEVersion: o.E2EEVersion, ModelKeyMode: o.ModelKeyMode,
		OHTTP: o.OHTTP, DisableTLSBinding: o.DisableTLSBinding,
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
	s, summary, err := c.preflight(ctx, model, forceRefresh)
	if err != nil {
		return AttestationVerificationResult{}, err
	}
	result := cloneResult(s.result)
	result.ModelKey = s.modelKey()
	result.GoldenMeasurements = summary
	return result, nil
}

func (c *inference) sessionForRequest(ctx context.Context, model string) (*session, error) {
	if c.retryCount(ctx) < 0 {
		return nil, detail("api.invalid_input", "field", "MaxRetries")
	}
	s, _, err := c.preflight(ctx, model, false)
	return s, err
}

// Authenticate the complete session before starting Golden. A cached mismatch
// can renew evidence once, independently of the verifier's catalog refresh.
func (c *inference) preflight(ctx context.Context, model string, forceRefresh bool) (*session, *GoldenMeasurementsResult, error) {
	s, cached, err := c.loadSession(ctx, model, forceRefresh)
	verifier := c.options.GoldenMeasurements
	if err != nil || verifier == nil {
		return s, nil, err
	}
	ctx, cancel := withClientLifetime(ctx, c.ctx)
	defer cancel()
	check := func(current *session, options GoldenVerificationOptions) (*GoldenMeasurementsResult, error) {
		evidence := cloneResult(current.result)
		if evidence.Gateway == nil {
			return nil, goldenError("invalid_evidence")
		}
		return VerifyGoldenMeasurements(ctx, *evidence.Gateway, evidence.Models, verifier, options)
	}
	summary, err := check(s, GoldenVerificationOptions{ForceRefresh: forceRefresh})
	if cached && shouldRefreshGoldenInputs(err) {
		s, _, err = c.loadSession(ctx, model, true)
		if err != nil {
			return nil, nil, err
		}
		summary, err = check(s, GoldenVerificationOptions{IsRetry: true})
	}
	if err != nil {
		return nil, nil, withEvidence(err, s.result)
	}
	return s, summary, nil
}
