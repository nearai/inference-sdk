//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	nearai "github.com/nearai/inference-sdk/go"
)

func TestMessagesJSONAndSSE(t *testing.T) {
	selected := selectedModels(t, "messages")
	if len(selected) != 1 {
		t.Fatal("expected one Anthropic Messages model")
	}
	for _, scenario := range []struct {
		algo  nearai.SigningAlgo
		ohttp bool
	}{
		{nearai.Ed25519, false}, {nearai.ECDSA, false}, {nearai.Ed25519, true},
	} {
		t.Run(fmt.Sprintf("algo=%s/ohttp=%t", scenario.algo, scenario.ohttp), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 180*time.Second)
			defer cancel()
			client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
				MaxRetries:    2,
				ClientOptions: nearai.ClientOptions{APIKey: required(t, "NEARAI_API_KEY"), BaseURL: required(t, "NEARAI_BASE_URL")},
				SigningAlgo:   scenario.algo, OHTTP: scenario.ohttp,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			for _, stream := range []bool{false, true} {
				request := nearai.MessagesNewParams{Model: anthropic.Model(selected[0].ID), MaxTokens: 128,
					Messages: []anthropic.MessageParam{anthropic.NewUserMessage(anthropic.NewTextBlock("Reply with the word OK."))},
				}
				id, text := "", ""
				if stream {
					events := client.Messages.NewStreaming(ctx, request)
					defer events.Close()
					stopped, stopReason := false, ""
					for events.Next() {
						event := events.Current()
						switch event.Type {
						case "message_start":
							id = event.Message.ID
						case "message_stop":
							stopped = true
						case "message_delta":
							stopReason = string(event.Delta.StopReason)
						case "content_block_delta":
							if event.Delta.Type == "text_delta" {
								text += event.Delta.Text
							}
						}
					}
					if err := events.Err(); err != nil {
						t.Fatal(err)
					}
					if !stopped || stopReason != "end_turn" {
						t.Fatal("SSE must reach end_turn, message_stop and EOF")
					}
				} else {
					message, err := client.Messages.New(ctx, request)
					if err != nil {
						t.Fatal(err)
					}
					if message.Type != "message" || message.StopReason != "end_turn" {
						t.Fatal("expected a complete Message")
					}
					id = message.ID
					for _, block := range message.Content {
						if block.Type == "text" {
							text += block.Text
						}
					}
				}
				if id == "" || strings.TrimSpace(text) == "" {
					t.Fatal("expected a nonempty complete Messages answer")
				}
				receiptCtx, receiptCancel := context.WithTimeout(ctx, 15*time.Second)
				err = retry(receiptCtx, func() error {
					receipt, err := client.VerifyResponse(receiptCtx, id)
					if err == nil && (receipt.ID != id || receipt.SignatureKind != "gateway" || receipt.Signature.Signer.SigningAlgo != scenario.algo) {
						t.Fatal("expected matching Gateway receipt")
					}
					return err
				})
				receiptCancel()
				if err != nil {
					t.Fatal(err)
				}
				t.Logf("Messages model=%s, stream=%t: verified Gateway receipt", selected[0].ID, stream)
			}
		})
	}
}
