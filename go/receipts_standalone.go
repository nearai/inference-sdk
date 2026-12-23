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
	record  *responseRecord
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

func (r *ResponseReceipt) store(id string, record *responseRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.record != nil {
		return failure("api.duplicate_completion_id", nil)
	}
	r.id = id
	r.record = record
	return nil
}

// VerifyResponse checks a standalone response after its body or stream is consumed.
func VerifyResponse(ctx context.Context, receipt *ResponseReceipt) (VerifiedCompletionResult, error) {
	if receipt == nil {
		return VerifiedCompletionResult{}, failure("api.completion_not_found", nil)
	}
	receipt.mu.Lock()
	id, record := receipt.id, receipt.record
	receipt.mu.Unlock()
	return record.verify(ctx, id, context.Background())
}
