package nearai

import (
	"context"
	"sync"
	"time"
)

// ClearResponseCache releases captured responses while keeping the client reusable.
func (c *clientState) ClearResponseCache() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.responseGeneration++
	clear(c.responses)
}

func (c *clientState) responseCacheGeneration() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.responseGeneration
}

// A standalone receipt retains only the wire capture and the request's
// signer constraints. Session evidence and cached results belong to the client.
type responseCapture struct {
	request, response    []byte
	bodyErr              error
	ready                chan struct{}
	modelKey             *ModelKey
	algo                 SigningAlgo
	original             ModelResponseContext
	modelKeyMode         string
	requireGatewaySigner bool
}

type responseRecord struct {
	*responseCapture
	binding   *receiptBinding
	expires   time.Time
	mu        sync.Mutex
	verifying *pendingResponse
}

type pendingResponse struct {
	done  chan struct{}
	value VerifiedCompletionResult
	err   error
}

func (c *clientState) storeResponse(id string, generation uint64, record *responseRecord) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return failure("api.client_closed", nil)
	}
	if generation != c.responseGeneration || c.responseTTL == 0 {
		return nil
	}
	now := time.Now()
	if existing := c.responses[id]; existing != nil && !existing.expired(now) {
		return failure("api.duplicate_completion_id", nil)
	}
	if record.ready == nil {
		record.expires = now.Add(c.responseTTL)
	}
	c.responses[id] = record
	return nil
}

// VerifyResponse checks a captured reply using the deployment selected at send time.
func (c *clientState) VerifyResponse(ctx context.Context, id string) (VerifiedCompletionResult, error) {
	c.mu.Lock()
	record := c.responses[id]
	if record != nil && record.expired(time.Now()) {
		record = nil
	}
	c.mu.Unlock()
	return record.verify(ctx, id, c.ctx)
}

func (r *responseRecord) expired(now time.Time) bool {
	return !r.expires.IsZero() && !now.Before(r.expires)
}

func (r *responseCapture) wait(ctx, lifetime context.Context) error {
	if r == nil {
		return failure("api.completion_not_found", nil)
	}
	if r.ready != nil {
		if err := waitForReceipt(ctx, lifetime, r.ready); err != nil {
			return err
		}
		if r.bodyErr != nil {
			return r.bodyErr
		}
	}
	return ctx.Err()
}

func (r *responseRecord) verify(ctx context.Context, id string, lifetime context.Context) (VerifiedCompletionResult, error) {
	if r == nil {
		return VerifiedCompletionResult{}, failure("api.completion_not_found", nil)
	}
	if err := r.wait(ctx, lifetime); err != nil {
		return VerifiedCompletionResult{}, err
	}
	r.mu.Lock()
	p := r.verifying
	if p == nil {
		p = &pendingResponse{done: make(chan struct{})}
		r.verifying = p
		go r.check(lifetime, id, p)
	}
	r.mu.Unlock()
	if err := waitForReceipt(ctx, lifetime, p.done); err != nil {
		return VerifiedCompletionResult{}, err
	}
	return p.value.clone(), p.err
}

func (result VerifiedCompletionResult) clone() VerifiedCompletionResult {
	if result.Attestation != nil {
		a := cloneAttestation(*result.Attestation)
		result.Attestation = &a
	}
	result.Attestations = cloneAttestations(result.Attestations)
	return result
}

// Cancelling one waiter must not cancel the shared stream or signature lookup.
func waitForReceipt(ctx, lifetime context.Context, ready <-chan struct{}) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-lifetime.Done():
		return failure("api.client_closed", nil)
	case <-ready:
		return nil
	}
}

func (r *responseRecord) check(lifetime context.Context, id string, p *pendingResponse) {
	// The shared lookup must allow the HTTP requests as well as both server-directed waits.
	timeout := defaultRequestTimeout
	if r.original.EndpointPath != "" {
		timeout += pqSignatureRetries * (defaultRequestTimeout + maxRetryDelay)
	}
	ctx, cancel := context.WithTimeout(lifetime, timeout)
	defer cancel()
	var value VerifiedCompletionResult
	sig, err := r.fetchSignature(ctx, r.binding.api, id, r.binding.algo)
	if err == nil {
		value, err = r.binding.verify(id, r.responseCapture, sig)
	} else if r.binding.onError != nil {
		r.binding.onError(err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	p.value, p.err = value, err
	if retrySignature(err) {
		r.verifying = nil
	} else {
		r.request, r.response, r.binding = nil, nil, nil
	}
	close(p.done)
}
