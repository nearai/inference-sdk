package nearai

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
)

// CreateChatCompletion accepts ordinary or future OpenAI fields and returns JSON.
//
// Deprecated: Use Chat.Completions.New instead.
func (c *inferenceClient) CreateChatCompletion(ctx context.Context, request any) (json.RawMessage, error) {
	return c.createJSON(ctx, "chat/completions", request)
}

// CreateResponse sends a Gateway Responses request and retains its exact wire
// bytes for VerifyResponse.
//
// Deprecated: Use Responses.New instead.
func (c *InferenceClient) CreateResponse(ctx context.Context, request any) (json.RawMessage, error) {
	return c.createJSON(ctx, "responses", request)
}

// CreateMessage sends an Anthropic Messages request and captures a Gateway receipt.
//
// Deprecated: Use Messages.New instead.
func (c *InferenceClient) CreateMessage(ctx context.Context, request any) (json.RawMessage, error) {
	return c.createJSON(ctx, "messages", request)
}

func (c *inferenceClient) createJSON(ctx context.Context, path string, request any) (json.RawMessage, error) {
	body, e := json.Marshal(request)
	if e != nil {
		return nil, e
	}
	if path == "responses" || path == "messages" {
		parsed, err := decodeObject(body)
		if err != nil {
			return nil, err
		}
		if parsed["stream"] == true {
			return nil, detail("api.invalid_input", "expected", "use HTTPClient for streaming Responses or Messages")
		}
	}
	req, e := http.NewRequestWithContext(ctx, "POST", c.api.endpoint(path, nil), bytes.NewReader(body))
	if e != nil {
		return nil, e
	}
	res, e := c.HTTPClient().Do(req)
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		if path == "chat/completions" && c.options.ModelKeyMode == "ephemeral" &&
			res.StatusCode == http.StatusConflict {
			body, err := io.ReadAll(res.Body)
			if err != nil {
				return nil, err
			}
			if isStaleModelKey(body) {
				return nil, &Error{
					Code: "api.stale_model_key",
					Details: map[string]any{
						"provider_error_code": staleModelKeyCode,
						"status":              res.StatusCode,
					},
				}
			}
		}
		return nil, detail("api.http_status", "status", res.StatusCode)
	}
	return io.ReadAll(res.Body)
}

// CreateSystemOne verifies attestation, sends a plaintext, nonstreaming Gateway
// decision and retains the bytes for VerifyResponse.
//
// Deprecated: Use [InferenceClient.SystemOne] instead.
func (c *InferenceClient) CreateSystemOne(ctx context.Context, request any) (SystemOneResult, error) {
	return c.CreateSystemOneWithHeaders(ctx, request, nil)
}

// CreateSystemOneWithHeaders adds per-call headers while preserving client-owned
// authentication and the generated body's identity encoding and integrity headers.
//
// Deprecated: Use [InferenceClient.SystemOneWithHeaders] instead.
func (c *InferenceClient) CreateSystemOneWithHeaders(ctx context.Context, request any, headers http.Header) (SystemOneResult, error) {
	data, decisionID, err := sendSystemOne(c, ctx, request, headers, false, decodeLegacySystemOneResponse)
	return SystemOneResult{Data: data, DecisionID: decisionID}, err
}

// FindModelAttestationForSignature returns the first report matching the response signer.
//
// Deprecated: use FindModelAttestationsForSignature to support shared signers.
func FindModelAttestationForSignature(items []VerifiedAttestation, sig CompletionSignature) (VerifiedAttestation, error) {
	matches, err := matchingModelAttestations(items, sig)
	if err != nil {
		return VerifiedAttestation{}, err
	}
	return cloneAttestation(matches[0]), nil
}

// Deprecated: Use IntelCPUVerifier.
type QuoteVerifier = IntelCPUVerifier

// Deprecated: Use NVIDIAGPUVerifier.
type GPUEvidenceVerifier = NVIDIAGPUVerifier

// Deprecated: Use DefaultNVIDIAGPUVerifierOptions.
type GPUVerifierOptions = DefaultNVIDIAGPUVerifierOptions

// Deprecated: Use CreateDefaultIntelCPUVerifier.
func CreateTDXQuoteVerifier(pccsURL string) QuoteVerifier {
	return CreateDefaultIntelCPUVerifier(pccsURL)
}

// Deprecated: Use CreateDefaultNVIDIAGPUVerifier.
func CreateGPUEvidenceVerifier(o GPUVerifierOptions) GPUEvidenceVerifier {
	return CreateDefaultNVIDIAGPUVerifier(o)
}

func (o *VerificationOptions) applyLegacyVerifiers() {
	if o.CPU.Intel == nil {
		o.CPU.Intel = o.QuoteVerifier
	}
	if o.GPU.NVIDIA == nil {
		o.GPU.NVIDIA = o.GPUVerifier
	}
}
