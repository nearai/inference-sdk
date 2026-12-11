package nearai_test

import (
	"encoding/json"
	"testing"

	"github.com/nearai/inference-sdk/go/ant"
	"github.com/nearai/inference-sdk/go/openai"
)

func TestProviderToolParams(t *testing.T) {
	chat := openai.ChatCompletionsNewParams{Tools: []openai.ChatCompletionToolUnionParam{{
		OfFunction: &openai.ChatCompletionFunctionToolParam{Function: openai.FunctionDefinitionParam{Name: "lookup"}},
	}}}
	response := openai.ResponsesNewParams{Tools: []openai.ToolUnionParam{{
		OfFunction: &openai.FunctionToolParam{Name: "lookup"},
	}}}
	message := ant.MessagesNewParams{Tools: []ant.ToolUnionParam{{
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
