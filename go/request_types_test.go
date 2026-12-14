package nearai_test

import (
	"encoding/json"
	"testing"

	nearai "github.com/nearai/inference-sdk/go"
	"github.com/nearai/inference-sdk/go/ant"
	"github.com/nearai/inference-sdk/go/openai"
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
