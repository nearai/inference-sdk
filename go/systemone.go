package nearai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/nearai/inference-sdk/go/internal/systemone"
	"github.com/nearai/inference-sdk/go/typesafe"
)

// SystemOne sends a decision request and returns its answers and receipt ID.
func (c *InferenceClient) SystemOne(ctx context.Context, request typesafe.SystemOneParams) (typesafe.SystemOneDecision, error) {
	return c.SystemOneWithHeaders(ctx, request, nil)
}

// SystemOneWithHeaders adds headers to a single decision request.
func (c *InferenceClient) SystemOneWithHeaders(ctx context.Context, request typesafe.SystemOneParams, headers http.Header) (typesafe.SystemOneDecision, error) {
	data, decisionID, err := c.sendSystemOne(ctx, request, headers, true)
	if err != nil {
		return typesafe.SystemOneDecision{}, err
	}
	return typesafe.SystemOneDecision{
		Model: data.Model, Answers: data.Answers,
		Usage: data.Usage, DecisionID: decisionID,
	}, nil
}

func (c *InferenceClient) sendSystemOne(ctx context.Context, request any, headers http.Header, validateQuestions bool) (typesafe.SystemOneResponse, string, error) {
	generation := c.responseCacheGeneration()
	if c.api.direct || c.options.E2EE || c.options.OHTTP {
		return typesafe.SystemOneResponse{}, "", detail("api.invalid_input", "resource", "systemone")
	}
	body, err := json.Marshal(request)
	if err != nil {
		return typesafe.SystemOneResponse{}, "", failure("api.invalid_input", err)
	}
	parsed, err := decodeObject(body)
	if err != nil {
		return typesafe.SystemOneResponse{}, "", failure("api.invalid_input", err)
	}
	model, ok := parsed["model"].(string)
	_, stream := parsed["stream"]
	if !ok || model == "" || stream {
		return typesafe.SystemOneResponse{}, "", detail("api.invalid_input", "resource", "systemone")
	}
	questions, _ := parsed["questions"].(map[string]any)
	if validateQuestions {
		if !systemone.IsContent(parsed["state"]) || len(questions) == 0 {
			return typesafe.SystemOneResponse{}, "", detail("api.invalid_input", "expected", "a state and at least one question")
		}
		for _, question := range questions {
			fields, _ := question.(map[string]any)
			if _, ok := fields["type"].(string); !ok || !systemone.IsContent(fields["instructions"]) {
				return typesafe.SystemOneResponse{}, "", detail("api.invalid_input", "expected", "named questions with a type and instructions")
			}
		}
	}
	s, err := c.getSession(ctx, model)
	if err != nil {
		return typesafe.SystemOneResponse{}, "", err
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.ctx, cancel)
	defer cancel()
	defer stop()
	req, err := http.NewRequestWithContext(ctx, "POST", c.api.endpoint("systemone", nil), bytes.NewReader(body))
	if err != nil {
		return typesafe.SystemOneResponse{}, "", err
	}
	req.GetBody = nil
	req.Header = c.api.headers.Clone()
	for k, v := range headers {
		req.Header[http.CanonicalHeaderKey(k)] = append([]string(nil), v...)
	}
	for _, name := range []string{"Authorization", "Api-Key"} {
		req.Header.Del(name)
		for _, value := range c.api.headers.Values(name) {
			req.Header.Add(name, value)
		}
	}
	removeE2EEHeaders(req.Header)
	if s.selected != nil {
		req.Header.Set("X-Model-Pub-Key", s.selected.SigningPublicKey)
	}
	removeBodyHeaders(req.Header)
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set(NoAliasingHeader, "true")
	res, err := c.retryInference(ctx, func() (*http.Response, error) {
		attempt := req.Clone(ctx)
		attempt.Body = io.NopCloser(bytes.NewReader(body))
		response, err := s.transport.RoundTrip(attempt)
		return response, classifySendError(err)
	})
	if err != nil {
		return typesafe.SystemOneResponse{}, "", &Error{Code: "api.transport_failed", Details: map[string]any{"resource": "systemone", "reason": "request"}, Cause: err}
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return typesafe.SystemOneResponse{}, "", &Error{Code: "api.http_status", Details: map[string]any{"resource": "systemone", "status": res.StatusCode}}
	}
	id := res.Header.Get("X-Generation-Id")
	if id == "" {
		return typesafe.SystemOneResponse{}, "", detail("api.invalid_response", "resource", "systemone.x-generation-id")
	}
	if err := decodeResponse(res); err != nil {
		return typesafe.SystemOneResponse{}, "", &Error{Code: "api.transport_failed", Details: map[string]any{"resource": "systemone", "reason": "response_body"}, Cause: err}
	}
	wire, err := io.ReadAll(res.Body)
	if err != nil {
		var sdk *Error
		if errors.As(err, &sdk) {
			return typesafe.SystemOneResponse{}, "", err
		}
		return typesafe.SystemOneResponse{}, "", &Error{Code: "api.transport_failed", Details: map[string]any{"resource": "systemone", "reason": "response_body"}, Cause: err}
	}
	data, err := decodeSystemOneResponse(wire)
	if err != nil {
		return typesafe.SystemOneResponse{}, "", err
	}
	if validateQuestions {
		for name, question := range questions {
			fields, _ := question.(map[string]any)
			if answer, ok := data.Answers[name]; !ok || systemone.AnswerType(answer) != fields["type"] {
				return typesafe.SystemOneResponse{}, "", detail("api.invalid_response", "resource", "systemone.answers")
			}
		}
	}
	if err = c.register(id, body, wire, s, false, generation); err != nil {
		return typesafe.SystemOneResponse{}, "", err
	}
	return data, id, nil
}
