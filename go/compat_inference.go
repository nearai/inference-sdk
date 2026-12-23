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
func (c *inference) CreateChatCompletion(ctx context.Context, request any) (json.RawMessage, error) {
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

func (c *inference) createJSON(ctx context.Context, path string, request any) (json.RawMessage, error) {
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
