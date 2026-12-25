package nearai

import (
	"context"
	"errors"
)

type VerifiedCompletionResult struct {
	ID string
	// Deprecated: use ID. CompletionID contains the same value.
	CompletionID  string
	SignatureKind string
	Signature     CompletionSignature
	// Attestation contains Gateway evidence for gateway receipts.
	// For provider_tee receipts, this field holds the report selected for the request
	// key. Its use for model receipts is deprecated. Use Attestations instead.
	Attestation *VerifiedAttestation
	// Attestations contains every matching verified model deployment for provider_tee
	// receipts. It is empty for Gateway receipts.
	Attestations []VerifiedAttestation
}

type receiptBinding struct {
	api                  *cloudAPI
	algo                 SigningAlgo
	gateway              *VerifiedAttestation
	selected             *VerifiedAttestation
	reports              []VerifiedAttestation
	requireGatewaySigner bool
	requireModelSigner   bool
}

// Keep the signer and signature lookup selected for this particular send.
func (x *exchange) bindReceipt() *receiptBinding {
	s := x.session
	if s == nil {
		return nil
	}
	options := &x.client.options
	binding := &receiptBinding{api: s.api, algo: options.SigningAlgo, gateway: s.result.Gateway}
	binding.requireGatewaySigner = x.input.endpoint.requireGatewaySigner || s.selected == nil
	if !binding.requireGatewaySigner {
		binding.selected = s.selected
		binding.reports = s.evidence().Models
		binding.requireModelSigner = options.ModelKeyMode == "ephemeral"
	}
	return binding
}

func retrySignature(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var sdk *Error
	return errors.As(err, &sdk) && (sdk.Retryable || sdk.Code == "api.completion_signature_unavailable")
}

func (b *receiptBinding) verify(id string, capture *responseCapture, sig CompletionSignature) (VerifiedCompletionResult, error) {
	if sig.Signer.SigningAlgo != b.algo {
		return VerifiedCompletionResult{}, failure("signature.signer_mismatch", nil)
	}
	result := VerifiedCompletionResult{ID: id, CompletionID: id, SignatureKind: sig.Kind, Signature: sig}
	var err error
	switch sig.Kind {
	case "gateway":
		if b.requireModelSigner || b.gateway == nil {
			return VerifiedCompletionResult{}, signatureKindMismatch("provider_tee", sig.Kind)
		}
		result.Attestation = b.gateway
		err = VerifyGatewayResponse(capture.request, capture.response, sig, *b.gateway, id)
	case "provider_tee":
		if b.requireGatewaySigner {
			return VerifiedCompletionResult{}, signatureKindMismatch("gateway", sig.Kind)
		}
		if len(b.reports) == 0 {
			return VerifiedCompletionResult{}, failure("signature.signer_mismatch", nil)
		}
		result.Attestation = b.selected
		if result.Attestation == nil {
			// An unpinned standalone request can use any verified model signer.
			result.Attestations, err = matchingModelAttestations(b.reports, sig)
			if err != nil {
				return VerifiedCompletionResult{}, err
			}
			result.Attestation = &result.Attestations[0]
		}
		err = VerifyModelResponse(capture.request, capture.response, sig, *result.Attestation, capture.original)
		if err == nil && result.Attestations == nil {
			result.Attestations, err = matchingModelAttestations(b.reports, sig)
		}
	default:
		return VerifiedCompletionResult{}, failure("signature.kind_mismatch", nil)
	}
	if err != nil {
		return VerifiedCompletionResult{}, err
	}
	return result, nil
}
