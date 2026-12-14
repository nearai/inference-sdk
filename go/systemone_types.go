package nearai

import (
	"bytes"
	"encoding/json"
	"unicode/utf8"

	"github.com/nearai/inference-sdk/go/typesafe"
)

type SystemOneParams struct {
	Model     string                                  `json:"model"`
	State     typesafe.SystemOneContent               `json:"state"`
	Questions typesafe.SystemOneQuestions             `json:"questions"`
	Assets    map[string]typesafe.SystemOneImageAsset `json:"assets,omitempty"`
}

// UnmarshalJSON keeps numbers in arbitrary state content exact.
func (r *SystemOneParams) UnmarshalJSON(body []byte) error {
	type fields SystemOneParams
	var decoded fields
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return err
	}
	*r = SystemOneParams(decoded)
	return nil
}

// SystemOneDecision contains the named answers and the receipt ID for VerifyResponse.
type SystemOneDecision struct {
	Model      string                    `json:"model"`
	Answers    typesafe.SystemOneAnswers `json:"answers"`
	Usage      typesafe.SystemOneUsage   `json:"usage"`
	DecisionID string                    `json:"decision_id"`
}

func decodeSystemOneResponse(body []byte) (typesafe.SystemOneResponse, error) {
	var response typesafe.SystemOneResponse
	invalid := func() (typesafe.SystemOneResponse, error) {
		return typesafe.SystemOneResponse{}, detail("api.invalid_response", "resource", "systemone")
	}
	var fields map[string]json.RawMessage
	if !utf8.Valid(body) || json.Unmarshal(body, &fields) != nil {
		return invalid()
	}
	if id, ok := fields["id"]; ok && json.Unmarshal(id, &response.ID) != nil {
		return invalid()
	}
	if json.Unmarshal(fields["model"], &response.Model) != nil || response.Model == "" {
		return invalid()
	}
	if json.Unmarshal(fields["answers"], &response.Answers) != nil || response.Answers == nil {
		return invalid()
	}
	var usage map[string]json.RawMessage
	if json.Unmarshal(fields["usage"], &usage) != nil ||
		json.Unmarshal(usage["input_tokens"], &response.Usage.InputTokens) != nil ||
		json.Unmarshal(usage["output_tokens"], &response.Usage.OutputTokens) != nil {
		return invalid()
	}
	return response, nil
}
