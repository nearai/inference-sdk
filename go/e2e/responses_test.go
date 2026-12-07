//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"testing"
	"time"

	nearai "github.com/nearai/inference-sdk/go"
	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/responses"
)

func TestResponsesJSONAndSSE(t *testing.T) {
	selected := selectedModels(t, "responses")
	if len(selected) != 2 {
		t.Fatal("expected NEAR and OpenAI Responses models")
	}
	for _, selectedModel := range selected {
		model := selectedModel.ID
		for _, mode := range []struct {
			algo  nearai.SigningAlgo
			ohttp bool
		}{{nearai.Ed25519, false}, {nearai.ECDSA, false}, {nearai.Ed25519, true}} {
			t.Run(fmt.Sprintf("model=%s/algo=%s/ohttp=%t", model, mode.algo, mode.ohttp), func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 180*time.Second)
				defer cancel()
				client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
					ClientOptions: nearai.ClientOptions{APIKey: required(t, "NEARAI_API_KEY"), BaseURL: required(t, "NEARAI_BASE_URL")},
					OHTTP:         mode.ohttp, SigningAlgo: mode.algo,
				})
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
				for _, stream := range []bool{false, true} {
					request := nearai.ResponsesNewParams{
						Model: model, Store: openai.Bool(false), MaxOutputTokens: openai.Int(1024),
						Input: responses.ResponseNewParamsInputUnion{OfString: openai.String("Reply with the word OK.")},
					}
					var result *nearai.Response
					if stream {
						events := client.Responses.NewStreaming(ctx, request)
						defer events.Close()
						createdID := ""
						for events.Next() {
							event := events.Current()
							switch event.Type {
							case "response.created":
								createdID = event.Response.ID
							case "response.completed":
								if createdID == "" || event.Response.ID != createdID {
									t.Fatal("conflicting response IDs")
								}
								result = &event.Response
							}
						}
						if err := events.Err(); err != nil {
							t.Fatal(err)
						}
						if result == nil {
							t.Fatal("SSE must reach response.completed and EOF")
						}
					} else {
						result, err = client.Responses.New(ctx, request)
						if err != nil {
							t.Fatal(err)
						}
					}
					if result.ID == "" || result.Status != "completed" || len(result.Output) == 0 {
						t.Fatal("expected completed Responses output")
					}
					receiptCtx, receiptCancel := context.WithTimeout(ctx, 15*time.Second)
					err = retry(receiptCtx, func() error {
						receipt, err := client.VerifyResponse(receiptCtx, result.ID)
						if err == nil && (receipt.ID != result.ID || receipt.SignatureKind != "gateway" || receipt.Signature.Signer.SigningAlgo != mode.algo) {
							t.Fatal("expected matching Gateway receipt")
						}
						return err
					})
					receiptCancel()
					if err != nil {
						t.Fatal(err)
					}
					t.Logf("Responses stream=%t: verified Gateway receipt", stream)
				}
			})
		}
	}
}
