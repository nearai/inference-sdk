package nearai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"unicode/utf8"
)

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
	body, input, err := encodeSystemOneRequest(request, headers)
	if err != nil {
		return SystemOneResult{}, err
	}
	var data SystemOneResponse
	id, err := c.sendSystemOne(ctx, input.model, body, headers, func(wire []byte) error {
		var err error
		data, err = decodeLegacySystemOneResponse(wire)
		return err
	})
	if err != nil {
		return SystemOneResult{}, err
	}
	return SystemOneResult{Data: data, DecisionID: id}, nil
}

// Deprecated: Use [SystemOneDecisionQuestion] instead.
type SystemOneQuestion struct {
	Type         string           `json:"type"`
	Instructions SystemOneContent `json:"instructions"` // Required text, object, or array.
	Criteria     any              `json:"criteria,omitempty"`
}

// Deprecated: Use [SystemOneParams] instead.
type SystemOneRequest struct {
	Model     string                         `json:"model"`
	State     SystemOneContent               `json:"state"`
	Questions map[string]SystemOneQuestion   `json:"questions"`
	Assets    map[string]SystemOneImageAsset `json:"assets,omitempty"`
}

// Deprecated: Use [SystemOneDecisionBoxCoordinates] instead.
type SystemOneBoxCoordinates struct {
	Top    float64                    `json:"top"`
	Bottom float64                    `json:"bottom"`
	Left   float64                    `json:"left"`
	Right  float64                    `json:"right"`
	Extra  map[string]json.RawMessage `json:"-"`
}

func (b *SystemOneBoxCoordinates) UnmarshalJSON(body []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return err
	}
	var box SystemOneBoxCoordinates
	for name, target := range map[string]*float64{
		"top": &box.Top, "bottom": &box.Bottom, "left": &box.Left, "right": &box.Right,
	} {
		value := fields[name]
		if string(value) == "null" || json.Unmarshal(value, target) != nil {
			return errors.New("System One box requires top, bottom, left, and right numbers")
		}
	}
	box.Extra = systemOneExtras(fields, "top", "bottom", "left", "right")
	*b = box
	return nil
}

// Deprecated: Use [SystemOneDecisionAnswer] instead.
type SystemOneAnswer struct {
	Type          string                      `json:"type"`
	Noul          *float64                    `json:"noul,omitempty"`
	Choice        *string                     `json:"choice,omitempty"`
	Score         *float64                    `json:"score,omitempty"`
	Box           *SystemOneBoxCoordinates    `json:"box,omitempty"`
	Confidence    *float64                    `json:"confidence,omitempty"`
	Probabilities map[string]float64          `json:"probabilities,omitempty"`
	Legend        map[string]SystemOneContent `json:"legend,omitempty"`
	Extra         map[string]json.RawMessage  `json:"-"`
}

// UnmarshalJSON only assigns fields of the selected variant. Future fields,
// including names belonging to another variant, remain available in Extra.
func (a *SystemOneAnswer) UnmarshalJSON(body []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return err
	}
	*a = SystemOneAnswer{}
	if err := json.Unmarshal(fields["type"], &a.Type); err != nil {
		return err
	}
	selected := map[string]any{}
	switch a.Type {
	case "noul":
		selected["noul"] = &a.Noul
	case "choice":
		selected["choice"], selected["confidence"], selected["probabilities"] = &a.Choice, &a.Confidence, &a.Probabilities
	case "score":
		selected["score"], selected["confidence"], selected["probabilities"], selected["legend"] = &a.Score, &a.Confidence, &a.Probabilities, &a.Legend
	case "box":
		selected["box"], selected["confidence"] = &a.Box, &a.Confidence
	}
	known := []string{"type"}
	for name, target := range selected {
		if raw, ok := fields[name]; ok {
			decoder := json.NewDecoder(bytes.NewReader(raw))
			// Typed scalar fields still use float64; opaque legend content must
			// retain numeric values without converting them through float64.
			decoder.UseNumber()
			if err := decoder.Decode(target); err != nil {
				return err
			}
		}
		known = append(known, name)
	}
	a.Extra = systemOneExtras(fields, known...)
	return nil
}

// Deprecated: Use [SystemOneDecisionUsage] instead.
type SystemOneUsage struct {
	InputTokens  uint64                     `json:"input_tokens"`
	OutputTokens uint64                     `json:"output_tokens"`
	Extra        map[string]json.RawMessage `json:"-"`
}

// Deprecated: Use [SystemOneDecisionResponse] instead.
type SystemOneResponse struct {
	ID      *string                    `json:"id,omitempty"`
	Model   string                     `json:"model"`
	Answers map[string]SystemOneAnswer `json:"answers"`
	Usage   SystemOneUsage             `json:"usage"`
	Extra   map[string]json.RawMessage `json:"-"`
}

// SystemOneResult contains unverified output. Pass DecisionID to VerifyResponse
// before trusting Data. The receipt always uses the captured original bytes.
//
// Deprecated: Use [SystemOneDecision] instead.
type SystemOneResult struct {
	Data       SystemOneResponse
	DecisionID string
}

func systemOneExtras(extra map[string]json.RawMessage, known ...string) map[string]json.RawMessage {
	for _, name := range known {
		delete(extra, name)
	}
	return extra
}

func decodeLegacySystemOneResponse(body []byte) (SystemOneResponse, error) {
	var response SystemOneResponse
	invalid := func() (SystemOneResponse, error) {
		return SystemOneResponse{}, detail("api.invalid_response", "resource", "systemone")
	}
	var raw map[string]json.RawMessage
	if !utf8.Valid(body) || json.Unmarshal(body, &raw) != nil {
		return invalid()
	}
	if id, ok := raw["id"]; ok && json.Unmarshal(id, &response.ID) != nil {
		return invalid()
	}
	if json.Unmarshal(raw["model"], &response.Model) != nil || response.Model == "" {
		return invalid()
	}
	var usage map[string]json.RawMessage
	var input, output *uint64
	if json.Unmarshal(raw["usage"], &usage) != nil ||
		json.Unmarshal(usage["input_tokens"], &input) != nil || input == nil ||
		json.Unmarshal(usage["output_tokens"], &output) != nil || output == nil {
		return invalid()
	}
	response.Usage.InputTokens, response.Usage.OutputTokens = *input, *output
	var answers map[string]json.RawMessage
	if json.Unmarshal(raw["answers"], &answers) != nil || answers == nil {
		return invalid()
	}
	response.Answers = make(map[string]SystemOneAnswer, len(answers))
	response.Extra = systemOneExtras(raw, "id", "model", "answers", "usage")
	response.Usage.Extra = systemOneExtras(usage, "input_tokens", "output_tokens")
	probability := func(p *float64) bool { return p != nil && !math.IsNaN(*p) && !math.IsInf(*p, 0) && *p >= 0 && *p <= 1 }
	for key, value := range answers {
		var answer SystemOneAnswer
		if json.Unmarshal(value, &answer) != nil {
			return invalid()
		}
		switch answer.Type {
		case "noul":
			if !probability(answer.Noul) {
				return invalid()
			}
		case "box":
			if answer.Box == nil {
				return invalid()
			}
		case "choice", "score":
			if !probability(answer.Confidence) || answer.Probabilities == nil {
				return invalid()
			}
			// Decode values as pointers as well: JSON null must not become zero.
			var fields map[string]json.RawMessage
			_ = json.Unmarshal(value, &fields)
			var values map[string]*float64
			_ = json.Unmarshal(fields["probabilities"], &values)
			for _, value := range values {
				if !probability(value) {
					return invalid()
				}
			}
			if answer.Type == "choice" && answer.Choice == nil {
				return invalid()
			}
			if answer.Type == "score" {
				if answer.Score == nil || math.IsInf(*answer.Score, 0) || math.IsNaN(*answer.Score) || answer.Legend == nil {
					return invalid()
				}
				for _, value := range answer.Legend {
					switch value.(type) {
					case string, []any, map[string]any:
					default:
						return invalid()
					}
				}
			}
		default:
			return invalid()
		}
		response.Answers[key] = answer
	}
	return response, nil
}
