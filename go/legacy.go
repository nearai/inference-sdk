package nearai

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
)

// CreateChatCompletion accepts ordinary or future OpenAI fields and returns JSON.
// For streaming or typed requests, use HTTPClient with the official Go OpenAI SDK.
//
// Deprecated: Use Chat.Completions.New instead.
func (c *InferenceClient) CreateChatCompletion(ctx context.Context, request any) (json.RawMessage, error) {
	return c.createJSON(ctx, "chat/completions", request)
}

// CreateResponse sends a Gateway Responses request and retains its exact wire
// bytes for VerifyResponse. Use HTTPClient with openai-go for typed SSE events.
//
// Deprecated: Use Responses.New instead.
func (c *InferenceClient) CreateResponse(ctx context.Context, request any) (json.RawMessage, error) {
	return c.createJSON(ctx, "responses", request)
}

// CreateMessage sends an Anthropic Messages request and captures a Gateway receipt.
// For streaming, send POST messages with HTTPClient and consume the full body.
//
// Deprecated: Use Messages.New instead.
func (c *InferenceClient) CreateMessage(ctx context.Context, request any) (json.RawMessage, error) {
	return c.createJSON(ctx, "messages", request)
}

func (c *InferenceClient) createJSON(ctx context.Context, path string, request any) (json.RawMessage, error) {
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
		return nil, detail("api.http_status", "status", res.StatusCode)
	}
	return io.ReadAll(res.Body)
}

// SystemOneResult contains unverified output. Pass DecisionID to VerifyResponse
// before trusting Data. The receipt always uses the captured original bytes.
//
// Deprecated: Use SystemOneDecision instead.
type SystemOneResult struct {
	Data       SystemOneResponse
	DecisionID string
}

// CreateSystemOne sends a plaintext, nonstreaming Gateway decision once. It
// verifies attestation before sending, then retains exact bytes for VerifyResponse.
//
// Deprecated: Use [InferenceClient.SystemOne] instead.
func (c *InferenceClient) CreateSystemOne(ctx context.Context, request any) (SystemOneResult, error) {
	data, decisionID, err := c.sendSystemOne(ctx, request, nil)
	return SystemOneResult{Data: data, DecisionID: decisionID}, err
}

// CreateSystemOneWithHeaders adds per-call headers while preserving client-owned
// authentication and the generated body's identity encoding and integrity headers.
//
// Deprecated: Use [InferenceClient.SystemOneWithHeaders] instead.
func (c *InferenceClient) CreateSystemOneWithHeaders(ctx context.Context, request any, headers http.Header) (SystemOneResult, error) {
	data, decisionID, err := c.sendSystemOne(ctx, request, headers)
	return SystemOneResult{Data: data, DecisionID: decisionID}, err
}
