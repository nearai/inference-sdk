package nearai

import (
	"encoding/json"
	"unicode/utf8"

	"github.com/nearai/inference-sdk/go/typesafe"
)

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
