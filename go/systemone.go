package nearai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"golang.org/x/net/http/httpguts"
)

// SystemOne sends a decision request and returns its answers and receipt ID.
func (c *InferenceClient) SystemOne(ctx context.Context, request SystemOneParams) (SystemOneDecision, error) {
	return c.SystemOneWithHeaders(ctx, request, nil)
}

// SystemOneWithHeaders adds headers to a single decision request.
func (c *InferenceClient) SystemOneWithHeaders(ctx context.Context, request SystemOneParams, headers http.Header) (SystemOneDecision, error) {
	data, decisionID, err := sendSystemOne(c, ctx, request, headers, true, decodeDecisionResponse)
	if err != nil {
		return SystemOneDecision{}, err
	}
	return SystemOneDecision{
		Model: data.Model, Answers: data.Answers, Usage: data.Usage, DecisionID: decisionID,
	}, nil
}

func decodeDecisionResponse(wire []byte, questions map[string]any) (SystemOneDecisionResponse, error) {
	data, err := decodeSystemOneResponse(wire)
	if err != nil {
		return data, err
	}
	for name, question := range questions {
		fields, _ := question.(map[string]any)
		if answer, ok := data.Answers[name]; !ok || answer.answerType() != fields["type"] {
			return SystemOneDecisionResponse{}, detail("api.invalid_response", "resource", "systemone.answers")
		}
	}
	return data, nil
}

func sendSystemOne[T any](c *InferenceClient, ctx context.Context, request any, headers http.Header, validateQuestions bool, decode func([]byte, map[string]any) (T, error)) (T, string, error) {
	var zero T
	generation := c.responseCacheGeneration()
	if c.api.direct || c.options.E2EE || c.options.OHTTP || c.options.SigningAlgo.isMLDSA() {
		return zero, "", detail("api.invalid_input", "resource", "systemone")
	}
	body, err := json.Marshal(request)
	if err != nil {
		return zero, "", failure("api.invalid_input", err)
	}
	parsed, err := decodeObject(body)
	if err != nil {
		return zero, "", failure("api.invalid_input", err)
	}
	model, ok := parsed["model"].(string)
	_, stream := parsed["stream"]
	if !ok || model == "" || stream {
		return zero, "", detail("api.invalid_input", "resource", "systemone")
	}
	questions, _ := parsed["questions"].(map[string]any)
	if validateQuestions {
		if !isSystemOneContent(parsed["state"]) || len(questions) == 0 {
			return zero, "", detail("api.invalid_input", "expected", "a state and at least one question")
		}
		for _, question := range questions {
			fields, _ := question.(map[string]any)
			if _, ok := fields["type"].(string); !ok || !isSystemOneContent(fields["instructions"]) {
				return zero, "", detail("api.invalid_input", "expected", "named questions with a type and instructions")
			}
		}
	}
	for name, values := range headers {
		if !httpguts.ValidHeaderFieldName(name) {
			return zero, "", detail("api.invalid_input", "field", "headers")
		}
		for _, value := range values {
			if !httpguts.ValidHeaderFieldValue(value) {
				return zero, "", detail("api.invalid_input", "field", "headers")
			}
		}
	}
	transportCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.ctx, cancel)
	defer cancel()
	defer stop()
	req, err := http.NewRequestWithContext(transportCtx, "POST", c.api.endpoint("systemone", nil), bytes.NewReader(body))
	if err != nil {
		return zero, "", err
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
	removeBodyHeaders(req.Header)
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set(NoAliasingHeader, "true")
	var s *session
	res, err := c.retryInference(ctx, func() (*http.Response, error) {
		current, err := c.getSession(ctx, model)
		if err != nil {
			return nil, err
		}
		attempt := req.Clone(transportCtx)
		attempt.Body = io.NopCloser(bytes.NewReader(body))
		if current.selected != nil {
			attempt.Header.Set("X-Model-Pub-Key", current.selected.SigningPublicKey)
		}
		response, err := current.transport.RoundTrip(attempt)
		if err != nil {
			failure := &Error{Code: "api.transport_failed", Details: map[string]any{"resource": "systemone", "reason": "request"}, Cause: err}
			if _, ok := classifySendError(err).(transientSendError); ok {
				return nil, transientSendError{failure}
			}
			return nil, failure
		}
		s = current
		return response, nil
	})
	if err != nil {
		return zero, "", err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return zero, "", &Error{Code: "api.http_status", Details: map[string]any{"resource": "systemone", "status": res.StatusCode}}
	}
	id := res.Header.Get("X-Generation-Id")
	if id == "" {
		return zero, "", detail("api.invalid_response", "resource", "systemone.x-generation-id")
	}
	if err := decodeResponse(res); err != nil {
		return zero, "", &Error{Code: "api.transport_failed", Details: map[string]any{"resource": "systemone", "reason": "response_body"}, Cause: err}
	}
	wire, err := io.ReadAll(res.Body)
	if err != nil {
		var sdk *Error
		if errors.As(err, &sdk) {
			return zero, "", err
		}
		return zero, "", &Error{Code: "api.transport_failed", Details: map[string]any{"resource": "systemone", "reason": "response_body"}, Cause: err}
	}
	data, err := decode(wire, questions)
	if err != nil {
		return zero, "", err
	}
	if err = c.register(id, body, wire, s, false, generation); err != nil {
		return zero, "", err
	}
	return data, id, nil
}
