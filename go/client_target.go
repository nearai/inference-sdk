package nearai

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// Capture the cache generation once. A retry can choose a new session, but
// it must not repopulate a cache cleared while this call was in flight.
func (c *clientState) clientTarget() selectTarget {
	generation := c.responseCacheGeneration()
	return func(ctx context.Context, model string, plan inferencePlan) (inferenceTarget, error) {
		s, err := c.sessionForRequest(ctx, model, plan.pinModelKey)
		if err != nil {
			return inferenceTarget{}, err
		}
		onError := func(err error) {
			var sdk *Error
			if errors.As(err, &sdk) && sdk.Code == "binding.spki_fingerprint_mismatch" {
				c.invalidateSession(model, s)
			}
		}
		target := inferenceTarget{roundTrip: func(req *http.Request) (*http.Response, error) {
			res, err := s.transport.RoundTrip(req)
			if err != nil {
				onError(err)
			}
			return res, err
		}}
		if plan.pinModelKey {
			target.modelKey = s.modelKey()
			if c.options.ModelKeyMode == "ephemeral" {
				target.retireKey = func() { c.rejectKey(model, s) }
			}
		}
		if c.responseTTL != 0 {
			target.binding = s.bindReceipt(&c.options, plan)
			target.binding.onError = onError
			target.record = func(id string, record *responseRecord) error {
				return c.storeResponse(id, generation, record)
			}
			target.finishStream = c.finishStream
		}
		return target, nil
	}
}

func (c *clientState) finishStream(record *responseRecord) {
	c.mu.Lock()
	defer c.mu.Unlock()
	record.expires = time.Now().Add(c.responseTTL)
}

func (s *session) bindReceipt(options *InferenceOptions, plan inferencePlan) *receiptBinding {
	binding := &receiptBinding{api: s.api, algo: options.SigningAlgo, gateway: s.result.Gateway}
	binding.requireGatewaySigner = plan.requireGatewaySigner || s.selected == nil
	if !binding.requireGatewaySigner {
		binding.selected = s.selected
		binding.reports = s.evidence().Models
		binding.requireModelSigner = options.ModelKeyMode == "ephemeral"
	}
	return binding
}
