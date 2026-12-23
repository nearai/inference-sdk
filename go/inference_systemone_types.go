package nearai

import (
	"bytes"
	"encoding/json"
	"errors"
	"unicode/utf8"
)

// SystemOneContent is text, a JSON object, or an array. Business validation of
// request state and criteria belongs to the server. Response numbers nested in
// structured content are json.Number values so their precision is preserved.
type SystemOneContent = any

// SystemOneDecisionQuestion is a Noul, Choice, Score, or Box question.
type SystemOneDecisionQuestion interface {
	json.Marshaler
	questionType() string
}

type SystemOneNoulCriteria struct {
	Yes SystemOneContent `json:"true,omitempty"`
	No  SystemOneContent `json:"false,omitempty"`
}
type SystemOneNoulQuestion struct {
	Instructions SystemOneContent       `json:"instructions"`
	Criteria     *SystemOneNoulCriteria `json:"criteria,omitempty"`
}
type SystemOneChoiceQuestion struct {
	Instructions SystemOneContent            `json:"instructions"`
	Criteria     map[string]SystemOneContent `json:"criteria"`
}
type SystemOneScoreQuestion struct {
	Instructions SystemOneContent   `json:"instructions"`
	Criteria     []SystemOneContent `json:"criteria"`
}
type SystemOneBoxQuestion struct {
	Instructions SystemOneContent `json:"instructions"`
}

func (SystemOneNoulQuestion) questionType() string { return "noul" }
func (q SystemOneNoulQuestion) MarshalJSON() ([]byte, error) {
	type fields SystemOneNoulQuestion
	return json.Marshal(struct {
		Type string `json:"type"`
		fields
	}{q.questionType(), fields(q)})
}

func (SystemOneChoiceQuestion) questionType() string { return "choice" }
func (q SystemOneChoiceQuestion) MarshalJSON() ([]byte, error) {
	type fields SystemOneChoiceQuestion
	return json.Marshal(struct {
		Type string `json:"type"`
		fields
	}{q.questionType(), fields(q)})
}

func (SystemOneScoreQuestion) questionType() string { return "score" }
func (q SystemOneScoreQuestion) MarshalJSON() ([]byte, error) {
	type fields SystemOneScoreQuestion
	return json.Marshal(struct {
		Type string `json:"type"`
		fields
	}{q.questionType(), fields(q)})
}

func (SystemOneBoxQuestion) questionType() string { return "box" }
func (q SystemOneBoxQuestion) MarshalJSON() ([]byte, error) {
	type fields SystemOneBoxQuestion
	return json.Marshal(struct {
		Type string `json:"type"`
		fields
	}{q.questionType(), fields(q)})
}

// SystemOneQuestions maps the caller's names to their question variants.
type SystemOneQuestions map[string]SystemOneDecisionQuestion

func (q *SystemOneQuestions) UnmarshalJSON(body []byte) error {
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(body, &entries); err != nil || entries == nil {
		*q = nil
		return err
	}
	questions := make(SystemOneQuestions, len(entries))
	for name, raw := range entries {
		var header struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(raw, &header); err != nil {
			return err
		}
		var question SystemOneDecisionQuestion
		switch header.Type {
		case "noul":
			question = &SystemOneNoulQuestion{}
		case "choice":
			question = &SystemOneChoiceQuestion{}
		case "score":
			question = &SystemOneScoreQuestion{}
		case "box":
			question = &SystemOneBoxQuestion{}
		default:
			return errors.New("unknown System One question type")
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if err := decoder.Decode(question); err != nil {
			return err
		}
		questions[name] = question
	}
	*q = questions
	return nil
}

type SystemOneParams struct {
	Model     string                         `json:"model"`
	State     SystemOneContent               `json:"state"`
	Questions SystemOneQuestions             `json:"questions"`
	Assets    map[string]SystemOneImageAsset `json:"assets,omitempty"`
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

type SystemOneImageFormat = string

const (
	SystemOnePNG  SystemOneImageFormat = "png"
	SystemOneJPG  SystemOneImageFormat = "jpg"
	SystemOneJPEG SystemOneImageFormat = "jpeg"
)

// SystemOneImageAsset holds PNG or JPEG data in standard base64, without a data URL prefix.
type SystemOneImageAsset struct {
	Type       string               `json:"type,omitempty"` // Optional; when present, use "image".
	Format     SystemOneImageFormat `json:"format"`         // png, jpg, or jpeg.
	DataBase64 string               `json:"data_base64"`
}
type SystemOneDecisionBoxCoordinates struct {
	Top    float64 `json:"top"`
	Bottom float64 `json:"bottom"`
	Left   float64 `json:"left"`
	Right  float64 `json:"right"`
}

func (b *SystemOneDecisionBoxCoordinates) UnmarshalJSON(body []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return err
	}
	var bounds SystemOneDecisionBoxCoordinates
	for key, target := range map[string]*float64{
		"top": &bounds.Top, "bottom": &bounds.Bottom, "left": &bounds.Left, "right": &bounds.Right,
	} {
		value := fields[key]
		if string(value) == "null" || json.Unmarshal(value, target) != nil {
			return errors.New("System One box requires top, bottom, left, and right numbers")
		}
	}
	*b = bounds
	return nil
}

// SystemOneDecisionAnswer is one of the four concrete answer types returned in Answers.
type SystemOneDecisionAnswer interface{ answerType() string }

type systemOneAnswerFields struct {
	Type string `json:"type"`
}

func (a systemOneAnswerFields) answerType() string { return a.Type }

type SystemOneNoulAnswer struct {
	systemOneAnswerFields
	Noul float64 `json:"noul"`
}
type SystemOneChoiceAnswer struct {
	systemOneAnswerFields
	Choice        string             `json:"choice"`
	Confidence    float64            `json:"confidence"`
	Probabilities map[string]float64 `json:"probabilities"`
}
type SystemOneScoreAnswer struct {
	systemOneAnswerFields
	Score         float64                     `json:"score"`
	Confidence    float64                     `json:"confidence"`
	Probabilities map[string]float64          `json:"probabilities"`
	Legend        map[string]SystemOneContent `json:"legend"`
}
type SystemOneBoxAnswer struct {
	systemOneAnswerFields
	Box        SystemOneDecisionBoxCoordinates `json:"box"`
	Confidence *float64                        `json:"confidence,omitempty"`
}

// SystemOneAnswers maps question names to their decoded answer variants.
type SystemOneAnswers map[string]SystemOneDecisionAnswer

func (a *SystemOneAnswers) UnmarshalJSON(body []byte) error {
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(body, &entries); err != nil || entries == nil {
		*a = nil
		return err
	}
	answers := make(SystemOneAnswers, len(entries))
	for name, raw := range entries {
		answer, err := decodeSystemOneAnswer(raw)
		if err != nil {
			return err
		}
		answers[name] = answer
	}
	*a = answers
	return nil
}

func decodeSystemOneAnswer(raw json.RawMessage) (SystemOneDecisionAnswer, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	var common systemOneAnswerFields
	if err := json.Unmarshal(fields["type"], &common.Type); err != nil {
		return nil, err
	}

	read := func(key string, target any) error {
		value := fields[key]
		if len(value) == 0 || string(value) == "null" {
			return errors.New("missing System One answer field: " + key)
		}
		decoder := json.NewDecoder(bytes.NewReader(value))
		decoder.UseNumber()
		return decoder.Decode(target)
	}
	probability := func(key string) (float64, error) {
		var p float64
		err := read(key, &p)
		if err == nil && (p < 0 || p > 1) {
			err = errors.New("invalid System One probability")
		}
		return p, err
	}
	switch common.Type {
	case "noul":
		p, err := probability("noul")
		return SystemOneNoulAnswer{common, p}, err
	case "box":
		answer := SystemOneBoxAnswer{systemOneAnswerFields: common}
		if err := read("box", &answer.Box); err != nil {
			return nil, err
		}
		if v, ok := fields["confidence"]; ok {
			if err := json.Unmarshal(v, &answer.Confidence); err != nil {
				return nil, err
			}

		}
		return answer, nil
	case "choice", "score":
		confidence, err := probability("confidence")
		if err != nil {
			return nil, err
		}
		var rawProbabilities map[string]*float64
		if err := read("probabilities", &rawProbabilities); err != nil {
			return nil, err
		}
		probabilities := make(map[string]float64, len(rawProbabilities))
		for k, p := range rawProbabilities {
			if p == nil || *p < 0 || *p > 1 {
				return nil, errors.New("invalid System One probability")
			}
			probabilities[k] = *p
		}
		if common.Type == "choice" {
			var choice string
			if err := read("choice", &choice); err != nil {
				return nil, err
			}
			return SystemOneChoiceAnswer{common, choice, confidence, probabilities}, nil
		}
		answer := SystemOneScoreAnswer{systemOneAnswerFields: common, Confidence: confidence, Probabilities: probabilities}
		if err := read("score", &answer.Score); err != nil {
			return nil, err
		}
		if err := read("legend", &answer.Legend); err != nil {
			return nil, err
		}
		for _, content := range answer.Legend {
			if !isSystemOneContent(content) {
				return nil, errors.New("invalid System One legend")
			}
		}
		return answer, nil
	default:
		return nil, errors.New("unknown System One answer type")
	}
}

type SystemOneDecisionUsage struct {
	InputTokens  *uint64 `json:"input_tokens"`
	OutputTokens *uint64 `json:"output_tokens"`
}
type SystemOneDecisionResponse struct {
	ID      *string                `json:"id,omitempty"`
	Model   string                 `json:"model"`
	Answers SystemOneAnswers       `json:"answers"`
	Usage   SystemOneDecisionUsage `json:"usage"`
}

// SystemOneDecision contains the named answers and the receipt ID for VerifyResponse.
type SystemOneDecision struct {
	Model      string                 `json:"model"`
	Answers    SystemOneAnswers       `json:"answers"`
	Usage      SystemOneDecisionUsage `json:"usage"`
	DecisionID string                 `json:"decision_id"`
}

func decodeSystemOneResponse(body []byte) (SystemOneDecisionResponse, error) {
	body = bytes.TrimPrefix(body, []byte("\ufeff"))
	var response SystemOneDecisionResponse
	invalid := func() (SystemOneDecisionResponse, error) {
		return SystemOneDecisionResponse{}, detail("api.invalid_response", "resource", "systemone")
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

func isSystemOneContent(value any) bool {
	switch value.(type) {
	case string, map[string]any, []any:
		return true
	}
	return false
}
