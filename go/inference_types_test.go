package nearai_test

import (
	"encoding/json"
	"testing"

	nearai "github.com/nearai/inference-sdk/go"
	"github.com/nearai/inference-sdk/go/ant"
	antconstant "github.com/nearai/inference-sdk/go/ant/shared/constant"
	"github.com/nearai/inference-sdk/go/openai"
	openaiconstant "github.com/nearai/inference-sdk/go/openai/shared/constant"
	"github.com/nearai/inference-sdk/go/typesafe"
)

func TestProviderToolParams(t *testing.T) {
	chat := nearai.ChatCompletionsNewParams{Tools: []openai.ChatCompletionToolUnionParam{{
		OfFunction: &openai.ChatCompletionFunctionToolParam{Function: openai.FunctionDefinitionParam{Name: "lookup"}},
	}}}
	response := nearai.ResponsesNewParams{Tools: []openai.ToolUnionParam{{
		OfFunction: &openai.FunctionToolParam{Name: "lookup"},
	}}}
	message := nearai.MessagesNewParams{Tools: []ant.ToolUnionParam{{
		OfTool: &ant.ToolParam{Name: "lookup", InputSchema: ant.ToolInputSchemaParam{}},
	}}}
	for name, params := range map[string]any{"chat": chat, "responses": response, "messages": message} {
		body, err := json.Marshal(params)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var request struct{ Tools []json.RawMessage }
		if err := json.Unmarshal(body, &request); err != nil || len(request.Tools) != 1 {
			t.Fatalf("%s: missing tool in %s", name, body)
		}
	}
}

// Compile field assignments from the public response and stream types.
var (
	_ []openai.ChatCompletionChoice      = nearai.ChatCompletion{}.Choices
	_ openai.CompletionUsage             = nearai.ChatCompletion{}.Usage
	_ openaiconstant.ChatCompletion      = nearai.ChatCompletion{}.Object
	_ []openai.ChatCompletionChunkChoice = nearai.ChatCompletionChunk{}.Choices
	_ openai.ResponseUsage               = nearai.Response{}.Usage
	_ openai.ResponseOutputItemUnion     = nearai.ResponseStreamEvent{}.Item
	_ []ant.ContentBlockUnion            = nearai.Message{}.Content
	_ ant.Usage                          = nearai.Message{}.Usage
	_ antconstant.Message                = nearai.Message{}.Type
	_ ant.MessageDeltaUsage              = nearai.MessageStreamEvent{}.Usage
	_ typesafe.SystemOneQuestions        = nearai.SystemOneParams{}.Questions
	_ typesafe.SystemOneAnswers          = nearai.SystemOneDecision{}.Answers
)
