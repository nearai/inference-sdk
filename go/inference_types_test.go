package nearai_test

import (
	"encoding/json"
	"testing"

	"github.com/anthropics/anthropic-sdk-go/v2"
	nearai "github.com/nearai/inference-sdk/go"
	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/responses"
	"github.com/openai/openai-go/v3/shared"
)

func TestProviderToolParams(t *testing.T) {
	chat := nearai.ChatCompletionsNewParams{Tools: []openai.ChatCompletionToolUnionParam{{
		OfFunction: &openai.ChatCompletionFunctionToolParam{Function: shared.FunctionDefinitionParam{Name: "lookup"}},
	}}}
	response := nearai.ResponsesNewParams{Tools: []responses.ToolUnionParam{{
		OfFunction: &responses.FunctionToolParam{Name: "lookup"},
	}}}
	message := nearai.MessagesNewParams{Tools: []anthropic.ToolUnionParam{{
		OfTool: &anthropic.ToolParam{Name: "lookup", InputSchema: anthropic.ToolInputSchemaParam{}},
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

// Check that SDK results and stream events can be passed to the official clients' helpers.
var (
	_ openai.ChatCompletion              = nearai.ChatCompletion{}
	_ openai.ChatCompletionChunk         = nearai.ChatCompletionChunk{}
	_ responses.Response                 = nearai.Response{}
	_ responses.ResponseStreamEventUnion = nearai.ResponseStreamEvent{}
	_ anthropic.Message                  = nearai.Message{}
	_ anthropic.MessageStreamEventUnion  = nearai.MessageStreamEvent{}
)
