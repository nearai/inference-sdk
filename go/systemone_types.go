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

// SystemOneQuestion is a Noul, Choice, Score, or Box question.
type SystemOneQuestion interface {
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
type SystemOneQuestions map[string]SystemOneQuestion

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
		var question SystemOneQuestion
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

type SystemOneRequest struct {
	Model     string                         `json:"model"`
	State     SystemOneContent               `json:"state"`
	Questions SystemOneQuestions             `json:"questions"`
	Assets    map[string]SystemOneImageAsset `json:"assets,omitempty"`
}

// UnmarshalJSON keeps numbers in arbitrary state content exact.
func (r *SystemOneRequest) UnmarshalJSON(body []byte) error {
	type fields SystemOneRequest
	var decoded fields
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return err
	}
	*r = SystemOneRequest(decoded)
	return nil
}

type SystemOneImageFormat string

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
type SystemOneBoxCoordinates struct {
	Top    float64                    `json:"top"`
	Bottom float64                    `json:"bottom"`
	Left   float64                    `json:"left"`
	Right  float64                    `json:"right"`
	Extra  map[string]json.RawMessage `json:"-"`
}

func (b *SystemOneBoxCoordinates) UnmarshalJSON(body []byte) error {
	// Missing/null coordinates are not zero-valued edges.
	var coordinates struct {
		Top, Bottom, Left, Right *float64
	}
	if err := json.Unmarshal(body, &coordinates); err != nil {
		return err
	}
	if coordinates.Top == nil || coordinates.Bottom == nil || coordinates.Left == nil || coordinates.Right == nil {
		return errors.New("System One box requires top, bottom, left, and right numbers")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return err
	}
	*b = SystemOneBoxCoordinates{
		Top: *coordinates.Top, Bottom: *coordinates.Bottom, Left: *coordinates.Left, Right: *coordinates.Right,
		Extra: systemOneExtras(fields, "top", "bottom", "left", "right"),
	}
	return nil
}

// SystemOneAnswer is one of the four concrete answer types returned in Answers.
type SystemOneAnswer interface{ answerType() string }

type systemOneAnswerFields struct {
	Type  string                     `json:"type"`
	Extra map[string]json.RawMessage `json:"-"`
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
	Box        SystemOneBoxCoordinates `json:"box"`
	Confidence *float64                `json:"confidence,omitempty"`
}

// SystemOneAnswers maps question names to their decoded answer variants.
type SystemOneAnswers map[string]SystemOneAnswer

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

func decodeSystemOneAnswer(raw json.RawMessage) (SystemOneAnswer, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	var common systemOneAnswerFields
	if err := json.Unmarshal(fields["type"], &common.Type); err != nil {
		return nil, err
	}
	delete(fields, "type")
	common.Extra = fields
	// Consume only the selected variant's fields, preserving all other keys in Extra.
	read := func(key string, target any) error {
		value := fields[key]
		if len(value) == 0 || string(value) == "null" {
			return errors.New("missing System One answer field: " + key)
		}
		delete(fields, key)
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
			delete(fields, "confidence")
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

type SystemOneUsage struct {
	InputTokens  *uint64                    `json:"input_tokens"`
	OutputTokens *uint64                    `json:"output_tokens"`
	Extra        map[string]json.RawMessage `json:"-"`
}
type SystemOneResponse struct {
	ID      *string                    `json:"id,omitempty"`
	Model   string                     `json:"model"`
	Answers SystemOneAnswers           `json:"answers"`
	Usage   SystemOneUsage             `json:"usage"`
	Extra   map[string]json.RawMessage `json:"-"`
}

// SystemOneDecision contains the named answers and the receipt ID for VerifyResponse.
type SystemOneDecision struct {
	Model      string           `json:"model"`
	Answers    SystemOneAnswers `json:"answers"`
	Usage      SystemOneUsage   `json:"usage"`
	DecisionID string           `json:"decision_id"`
}

func systemOneExtras(extra map[string]json.RawMessage, known ...string) map[string]json.RawMessage {
	for _, name := range known {
		delete(extra, name)
	}
	return extra
}

func decodeSystemOneResponse(body []byte) (SystemOneResponse, error) {
	var response SystemOneResponse
	invalid := func() (SystemOneResponse, error) {
		return SystemOneResponse{}, detail("api.invalid_response", "resource", "systemone")
	}
	if !utf8.Valid(body) || json.Unmarshal(body, &response) != nil || response.Model == "" || response.Answers == nil {
		return invalid()
	}
	var raw map[string]json.RawMessage
	if json.Unmarshal(body, &raw) != nil {
		return invalid()
	}
	var usage map[string]json.RawMessage
	if json.Unmarshal(raw["usage"], &usage) != nil || usage["input_tokens"] == nil || usage["output_tokens"] == nil {
		return invalid()
	}
	response.Extra = systemOneExtras(raw, "id", "model", "answers", "usage")
	response.Usage.Extra = systemOneExtras(usage, "input_tokens", "output_tokens")
	return response, nil
}

func isSystemOneContent(value any) bool {
	switch value.(type) {
	case string, map[string]any, []any:
		return true
	}
	return false
}
