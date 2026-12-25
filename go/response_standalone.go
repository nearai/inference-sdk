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

// ID returns the recorded response ID or api.completion_not_found if none
// has been captured yet. A stream may expose its ID before it finishes.
func (r *ResponseReceipt) ID() (string, error) {
	id, _ := r.snapshot()
	if id == "" {
		return "", failure("api.completion_not_found", nil)
	}
	return id, nil
}

func (r *ResponseReceipt) snapshot() (string, *responseCapture) {
	if r == nil {
		return "", nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.id, r.capture
}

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

// VerifyResponseOptions supplies the verified Gateway and model reports
// for the request and an optional signature for offline verification.
type VerifyResponseOptions struct {
	ClientOptions
	MaxRetries int
	Gateway    *VerifiedAttestation
	Models     []VerifiedAttestation
	// Signature skips lookup when supplied. ClientOptions and MaxRetries
	// apply only when Signature is nil.
	Signature *CompletionSignature
}

// VerifyResponse checks a standalone receipt using the supplied evidence.
// Finish reading the stream first. Each call fetches a signature unless one is supplied.
func VerifyResponse(ctx context.Context, receipt *ResponseReceipt, o VerifyResponseOptions) (VerifiedCompletionResult, error) {
	id, capture := receipt.snapshot()
	if err := capture.wait(ctx, context.Background()); err != nil {
		return VerifiedCompletionResult{}, err
	}
	if o.Gateway == nil || o.Gateway.Signer.SigningAlgo == "" {
		return VerifiedCompletionResult{}, detail("api.invalid_input", "field", "Gateway")
	}
	// Legacy unpinned requests leave the classical algorithm to the
	// caller's Gateway evidence. ML-DSA must be selected at send time.
	algo := o.Gateway.Signer.SigningAlgo
	if capture.algo != algo && (capture.algo != "" || algo.isMLDSA()) {
		return VerifiedCompletionResult{}, failure("signature.signer_mismatch", nil)
	}
	var signature CompletionSignature
	if o.Signature != nil {
		signature = *o.Signature
	} else {
		if o.MaxRetries < 0 {
			return VerifiedCompletionResult{}, detail("api.invalid_input", "field", "MaxRetries")
		}
		api, err := newCloudAPI(o.ClientOptions)
		if err != nil {
			return VerifiedCompletionResult{}, err
		}
		api.maxRetries = o.MaxRetries
		signature, err = capture.fetchSignature(ctx, api, id, o.Gateway.Signer.SigningAlgo)
		if err != nil {
			return VerifiedCompletionResult{}, err
		}
	}
	binding := receiptBinding{
		algo: o.Gateway.Signer.SigningAlgo, gateway: o.Gateway,
		requireGatewaySigner: capture.requireGatewaySigner || len(o.Models) == 0,
		requireModelSigner:   capture.modelKeyMode == "ephemeral",
	}
	if !binding.requireGatewaySigner {
		binding.reports, binding.selected = capture.modelReports(o.Models)
	}
	result, err := binding.verify(id, capture, signature)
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
		if key.SigningAlgo.isMLDSA() && (!sameHex(report.Report.EncryptionPublicKey, key.EncryptionPublicKey) ||
			key.ModelKeyID != "" && report.ModelKeyID != key.ModelKeyID) {
			continue
		}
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
