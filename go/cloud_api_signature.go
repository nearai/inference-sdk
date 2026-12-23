package nearai

import (
	"context"
	"encoding/json"
	"net/url"
)

type CompletionSignature struct {
	Kind       string          `json:"kind"`
	SignedText string          `json:"signedText"`
	Signature  string          `json:"signature"`
	Signer     SigningIdentity `json:"signer"`
}

// FetchCompletionSignature looks up a completion using only the configured
// credentials. A retryable 404 can also mean the completion is inaccessible.
func FetchCompletionSignature(ctx context.Context, id string, opts ClientOptions, algo SigningAlgo) (CompletionSignature, error) {
	api, err := newCloudAPI(opts)
	if err != nil {
		return CompletionSignature{}, err
	}
	return api.fetchCompletionSignature(ctx, id, algo)
}

func (c *cloudAPI) fetchCompletionSignature(ctx context.Context, id string, algo SigningAlgo) (CompletionSignature, error) {
	var sig CompletionSignature
	if id == "" || id == "." || id == ".." {
		return sig, invalidOption("completionID", "unsupported_value")
	}
	q, e := optionsQuery(FetchOptions{SigningAlgo: algo})
	if e != nil {
		return sig, e
	}
	b, _, e := c.get(ctx, "completion_signature", "signature/"+url.PathEscape(id), q)
	if e != nil {
		return sig, e
	}
	var raw struct {
		Kind      string      `json:"signature_kind"`
		Text      *string     `json:"text"`
		Signature *string     `json:"signature"`
		Algo      SigningAlgo `json:"signing_algo"`
		Address   string      `json:"signing_address"`
		ErrorCode *string     `json:"error_code"`
		Message   *string     `json:"message"`
	}
	if e = json.Unmarshal(b, &raw); e != nil {
		return sig, failure("api.invalid_response", e)
	}
	if raw.Text == nil || raw.Signature == nil || (raw.Kind != "gateway" && raw.Kind != "provider_tee") {
		if raw.ErrorCode == nil || raw.Message == nil {
			return sig, failure("api.invalid_response", nil)
		}
		// Partial signatures, including explicit nulls, are malformed.
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(b, &fields); err != nil {
			return sig, failure("api.invalid_response", err)
		}
		for _, name := range []string{"text", "signature", "signing_algo", "signing_address", "signature_kind"} {
			if _, present := fields[name]; present {
				return sig, failure("api.invalid_response", nil)
			}
		}
		return sig, &Error{
			Code:    "api.completion_signature_unavailable",
			Details: map[string]any{"providerErrorCode": *raw.ErrorCode, "providerMessage": *raw.Message},
		}
	}
	sig = CompletionSignature{raw.Kind, *raw.Text, *raw.Signature, SigningIdentity{raw.Algo, raw.Address}}
	if _, e = signingBytes(sig.Signer); e != nil {
		return sig, failure("api.invalid_response", e)
	}
	return sig, nil
}
