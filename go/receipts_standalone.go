package nearai

import (
	"context"
	"sync"
)

// ResponseReceipt retains one standalone request for later verification.
// Use a fresh zero value for each call and do not copy it after first use.
type ResponseReceipt struct {
	mu      sync.Mutex
	claimed bool
	id      string
	capture *responseCapture
}

func NewResponseReceipt() *ResponseReceipt { return &ResponseReceipt{} }

func (r *ResponseReceipt) claim() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.claimed {
		return detail("api.invalid_input", "field", "Receipt")
	}
	r.claimed = true
	return nil
}

func (r *ResponseReceipt) store(id string, capture *responseCapture) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.capture != nil {
		return failure("api.duplicate_completion_id", nil)
	}
	r.id = id
	r.capture = capture
	return nil
}

// VerifyResponseOptions supplies the connection for signature lookup and
// the already verified Gateway and model reports for the request.
type VerifyResponseOptions struct {
	ClientOptions
	MaxRetries int
	Gateway    *VerifiedAttestation
	Models     []VerifiedAttestation
}

// VerifyResponse checks a standalone receipt using the supplied evidence.
// Each invocation fetches the signature again. Finish reading the stream first.
func VerifyResponse(ctx context.Context, receipt *ResponseReceipt, o VerifyResponseOptions) (VerifiedCompletionResult, error) {
	if receipt == nil {
		return VerifiedCompletionResult{}, failure("api.completion_not_found", nil)
	}
	receipt.mu.Lock()
	id, capture := receipt.id, receipt.capture
	receipt.mu.Unlock()
	if err := capture.wait(ctx, context.Background()); err != nil {
		return VerifiedCompletionResult{}, err
	}
	if o.Gateway == nil || o.Gateway.Signer.SigningAlgo == "" {
		return VerifiedCompletionResult{}, detail("api.invalid_input", "field", "Gateway")
	}
	if o.MaxRetries < 0 {
		return VerifiedCompletionResult{}, detail("api.invalid_input", "field", "MaxRetries")
	}
	api, err := newCloudAPI(o.ClientOptions)
	if err != nil {
		return VerifiedCompletionResult{}, err
	}
	api.maxRetries = o.MaxRetries
	binding := receiptBinding{
		api: api, algo: o.Gateway.Signer.SigningAlgo, gateway: o.Gateway,
		gatewayOnly:  capture.gatewayOnly || len(o.Models) == 0,
		requireModel: capture.modelKeyMode == "ephemeral",
	}
	if !binding.gatewayOnly {
		binding.reports, binding.selected = capture.modelReports(o.Models)
	}
	result, err := binding.verify(ctx, id, capture.request, capture.response)
	return result.clone(), err
}

// A pinned request accepts only reports for the key used on the wire.
// Without a pin, the returned signature identifies the verified model.
func (r *responseCapture) modelReports(models []VerifiedAttestation) ([]VerifiedAttestation, *VerifiedAttestation) {
	key := r.modelKey
	if key == nil {
		return models, nil
	}
	var matches []VerifiedAttestation
	for _, report := range models {
		if report.Signer.SigningAlgo == key.SigningAlgo && report.Report.KeyMode == r.modelKeyMode &&
			sameHex(report.SigningPublicKey, key.PublicKey) {
			matches = append(matches, report)
		}
	}
	if len(matches) == 0 {
		return nil, nil
	}
	return matches, &matches[0]
}
