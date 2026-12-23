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
	api          *cloudAPI
	algo         SigningAlgo
	gateway      *VerifiedAttestation
	selected     *VerifiedAttestation
	reports      []VerifiedAttestation
	requireModel bool
}

// Keep the signer and signature lookup selected for this particular send.
func (x *exchange) bindReceipt() *receiptBinding {
	s := x.session
	if s == nil {
		return nil
	}
	options := &x.client.options
	binding := &receiptBinding{api: s.api, algo: options.SigningAlgo, gateway: s.result.Gateway}
	if !x.input.endpoint.gatewayOnly() {
		binding.selected = s.selected
		binding.reports = s.result.Models
		binding.requireModel = options.ModelKeyMode == "ephemeral"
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

func (b *receiptBinding) verify(ctx context.Context, id string, request, response []byte) (VerifiedCompletionResult, error) {
	sig, err := b.api.fetchCompletionSignature(ctx, id, b.algo)
	if err != nil {
		return VerifiedCompletionResult{}, err
	}
	if sig.Signer.SigningAlgo != b.algo {
		return VerifiedCompletionResult{}, failure("signature.signer_mismatch", nil)
	}
	result := VerifiedCompletionResult{ID: id, CompletionID: id, SignatureKind: sig.Kind, Signature: sig}
	switch sig.Kind {
	case "gateway":
		if b.requireModel || b.gateway == nil {
			return VerifiedCompletionResult{}, signatureKindMismatch("provider_tee", sig.Kind)
		}
		result.Attestation = b.gateway
		err = VerifyGatewayResponse(request, response, sig, *b.gateway)
	case "provider_tee":
		if b.selected == nil {
			return VerifiedCompletionResult{}, signatureKindMismatch("gateway", sig.Kind)
		}
		result.Attestation = b.selected
		err = VerifyModelResponse(request, response, sig, *b.selected)
		if err == nil {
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
