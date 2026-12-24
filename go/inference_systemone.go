package nearai

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"unicode/utf8"
)

// SystemOne sends one decision request and returns its answers and receipt ID.
func SystemOne(ctx context.Context, request SystemOneParams, o StandaloneInferenceOptions) (SystemOneDecision, error) {
	return SystemOneWithHeaders(ctx, request, o, nil)
}

// SystemOneWithHeaders adds headers to a single decision request.
func SystemOneWithHeaders(ctx context.Context, request SystemOneParams, o StandaloneInferenceOptions, headers http.Header) (SystemOneDecision, error) {
	c, err := newStandalone(o)
	if err != nil {
		return SystemOneDecision{}, err
	}
	return c.systemOne(ctx, request, headers)
}

// SystemOne sends a decision request and returns its answers and receipt ID.
func (c *InferenceClient) SystemOne(ctx context.Context, request SystemOneParams) (SystemOneDecision, error) {
	return c.systemOne(ctx, request, nil)
}

// SystemOneWithHeaders adds headers to a single decision request.
func (c *InferenceClient) SystemOneWithHeaders(ctx context.Context, request SystemOneParams, headers http.Header) (SystemOneDecision, error) {
	return c.systemOne(ctx, request, headers)
}

func (c *inference) systemOne(ctx context.Context, request SystemOneParams, headers http.Header) (SystemOneDecision, error) {
	body, input, err := encodeSystemOneRequest(request, headers)
	if err != nil {
		return SystemOneDecision{}, err
	}
	questions, err := decisionQuestions(input.fields)
	if err != nil {
		return SystemOneDecision{}, err
	}

	// Validate the provider response before the transport records its receipt.
	var data SystemOneDecisionResponse
	id, err := c.sendSystemOne(ctx, input.model, body, headers, func(wire []byte) error {
		var err error
		data, err = decodeDecisionResponse(wire, questions)
		return err
	})
	if err != nil {
		return SystemOneDecision{}, err
	}
	return SystemOneDecision{
		Model: data.Model, Answers: data.Answers, Usage: data.Usage, DecisionID: id,
	}, nil
}

func decisionQuestions(fields map[string]any) (map[string]string, error) {
	questions, _ := fields["questions"].(map[string]any)
	if !isSystemOneContent(fields["state"]) || len(questions) == 0 {
		return nil, invalidDecisionInput("a state and named questions with instructions")
	}
	types := make(map[string]string, len(questions))
	for name, question := range questions {
		fields, _ := question.(map[string]any)
		kind, ok := fields["type"].(string)
		if !ok || !isSystemOneContent(fields["instructions"]) {
			return nil, invalidDecisionInput("a state and named questions with instructions")
		}
		types[name] = kind
	}
	return types, nil
}

func decodeDecisionResponse(wire []byte, questions map[string]string) (SystemOneDecisionResponse, error) {
	data, err := decodeSystemOneResponse(wire)
	if err != nil {
		return data, err
	}
	for name, kind := range questions {
		if answer, ok := data.Answers[name]; !ok || answer.answerType() != kind {
			return SystemOneDecisionResponse{}, detail("api.invalid_response", "resource", "systemone.answers")
		}
	}
	return data, nil
}

type systemOneInput struct {
	model  string
	fields map[string]any
}

func encodeSystemOneRequest(request any, headers http.Header) ([]byte, systemOneInput, error) {
	if err := validateHeaders(headers); err != nil {
		return nil, systemOneInput{}, err
	}
	body, err := json.Marshal(request)
	if err != nil {
		return nil, systemOneInput{}, failure("api.invalid_input", err)
	}
	input, err := decodeSystemOneInput(body)
	return body, input, err
}

func invalidDecisionInput(expected string) error {
	err := invalidOption("systemone", "unsupported_value")
	err.Details["expected"] = expected
	return err
}

func decodeSystemOneInput(body []byte) (systemOneInput, error) {
	fields, err := decodeObject(body)
	model, _ := fields["model"].(string)
	if err != nil && (!json.Valid(body) || !utf8.Valid(body)) {
		return systemOneInput{}, invalidDecisionInput("a JSON System One request with a non-empty model")
	}
	if model == "" {
		err := invalidOption("model", "missing_model")
		err.Details["expected"] = "a non-empty model ID"
		return systemOneInput{}, err
	}
	if _, stream := fields["stream"]; stream {
		return systemOneInput{}, invalidDecisionInput("System One does not support streaming")
	}
	return systemOneInput{model: model, fields: fields}, nil
}

// sendSystemOne adapts a typed decision to the same request path used by HTTPClient.
func (c *inference) sendSystemOne(ctx context.Context, model string, body []byte, headers http.Header, validate func([]byte) error) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.api.endpoint("systemone", nil), nil)
	if err != nil {
		return "", err
	}
	req.Header = headers.Clone()
	res, err := c.execute(&inferenceRequest{
		original: req, endpoint: systemOneEndpoint, model: model, body: body,
		generation: c.responseCacheGeneration(), validateDecision: validate,
	})
	if err != nil {
		return "", err
	}
	defer res.Body.Close()

	return res.Header.Get("X-Generation-Id"), nil
}

func decisionTransportError(reason string, err error) error {
	var sdk *Error
	if errors.As(err, &sdk) {
		return err
	}
	failure := &Error{Code: "api.transport_failed", Details: map[string]any{"resource": "systemone", "reason": reason}, Cause: err}
	if reason == "request" {
		if transient, ok := classifySendError(err).(transientSendError); ok {
			return transientSendError{failure, transient.delay}
		}
	}
	return failure
}

func (x *exchange) receiveDecision(res *http.Response) (*http.Response, error) {
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		res.Body.Close()
		return nil, &Error{Code: "api.http_status", Details: map[string]any{"resource": "systemone", "status": res.StatusCode}}
	}
	if res.Header.Get("X-Generation-Id") == "" {
		res.Body.Close()
		return nil, detail("api.invalid_response", "resource", "systemone.x-generation-id")
	}
	if err := decodeResponse(res); err != nil {
		res.Body.Close()
		return nil, decisionTransportError("response_body", err)
	}
	return x.receiveJSON(res)
}
