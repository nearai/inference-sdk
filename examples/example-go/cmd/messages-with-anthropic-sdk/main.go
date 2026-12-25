package main

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"example.com/nearai-inference-example/internal/utils"
	anthropic "github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
	nearai "github.com/nearai/inference-sdk/go"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := run(ctx); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	apiKey, err := utils.APIKey()
	if err != nil {
		return err
	}
	model := utils.ModelOr("anthropic/claude-haiku-4-5")
	client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
		ClientOptions: nearai.ClientOptions{APIKey: apiKey, BaseURL: utils.BaseURL()},
	})
	if err != nil {
		return err
	}
	defer client.Close()

	api := anthropic.NewClient(
		option.WithAPIKey(apiKey),
		// Anthropic appends /v1/messages to the API root.
		option.WithBaseURL(strings.TrimSuffix(client.BaseURL(), "v1/")),
		option.WithHTTPClient(client.HTTPClient()),
		option.WithMaxRetries(0),
	)

	params := anthropic.MessageNewParams{
		Model: anthropic.Model(model),
		Messages: []anthropic.MessageParam{
			anthropic.NewUserMessage(anthropic.NewTextBlock("Reply with the word ok.")),
		},
		MaxTokens: 128,
	}

	if err := runNonStreamingExample(ctx, &api, client, params); err != nil {
		return err
	}
	return runStreamingExample(ctx, &api, client, params)
}

func runNonStreamingExample(
	ctx context.Context,
	api *anthropic.Client,
	client *nearai.InferenceClient,
	params anthropic.MessageNewParams,
) error {
	response, err := api.Messages.New(ctx, params)
	if err != nil {
		return err
	}
	verified, err := client.VerifyResponse(ctx, response.ID)
	if err != nil {
		return err
	}
	fmt.Printf("Verified %s response.\n", verified.SignatureKind)
	for _, block := range response.Content {
		if block.Type == "text" {
			fmt.Print(block.Text)
		}
	}
	fmt.Println()
	return nil
}

func runStreamingExample(
	ctx context.Context,
	api *anthropic.Client,
	client *nearai.InferenceClient,
	params anthropic.MessageNewParams,
) error {
	stream := api.Messages.NewStreaming(ctx, params)
	defer stream.Close()
	var id string
	for stream.Next() {
		event := stream.Current()
		if event.Type == "message_start" {
			id = event.Message.ID
		}
		if event.Type == "content_block_delta" && event.Delta.Type == "text_delta" {
			fmt.Print(event.Delta.Text)
		}
	}
	fmt.Println()
	if err := stream.Err(); err != nil {
		return err
	}
	if id == "" {
		return fmt.Errorf("stream returned no response ID")
	}
	verified, err := client.VerifyResponse(ctx, id)
	if err != nil {
		return err
	}
	fmt.Printf("Verified %s streaming response.\n", verified.SignatureKind)
	return nil
}
