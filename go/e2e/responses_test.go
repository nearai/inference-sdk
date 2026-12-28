//go:build e2e

package e2e

import (
	"context"
	"testing"
	"time"

	nearai "github.com/nearai/inference-sdk/go"
	openai "github.com/openai/openai-go/v3"
)

func TestResponses(t *testing.T) {
	cases := readCases(t)
	selected := selectedModels(t, "responses")
	for _, selectedModel := range selected {
		model := selectedModel.ID
		for _, mode := range cases.Receipts {
			if selectedModel.AMD && !mode.AMD {
				continue
			}
			t.Run(mode.ID+"/"+selectedModel.testName(), func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 180*time.Second)
				defer cancel()
				client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
					MaxRetries:        2,
					ClientOptions:     nearai.ClientOptions{APIKey: required(t, "NEARAI_API_KEY"), BaseURL: required(t, "NEARAI_BASE_URL")},
					OHTTP:             mode.OHTTP,
					SigningAlgo:       mode.Algo,
					ModelVerification: selectedModel.modelVerification(cases.AMDKDSURL),
				})
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
				for _, stream := range []bool{false, true} {
					request := nearai.ResponsesNewParams{
						Model: model, Store: openai.Bool(false), MaxOutputTokens: openai.Int(1024),
						Input: nearai.TextInput("Reply with the word OK."),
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
						if err == nil && (receipt.ID != result.ID || receipt.SignatureKind != "gateway" || receipt.Signature.Signer.SigningAlgo != mode.Algo) {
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
