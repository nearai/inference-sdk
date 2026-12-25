package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"example.com/nearai-inference-example/internal/utils"
	nearai "github.com/nearai/inference-sdk/go"
	"github.com/openai/openai-go/v3"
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
	model := utils.ModelOr("z-ai/glm-5.3-flash")
	client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
		ClientOptions: nearai.ClientOptions{APIKey: apiKey, BaseURL: utils.BaseURL()},
	})
	if err != nil {
		return err
	}
	defer client.Close()

	params := nearai.ResponsesNewParams{
		Model:           model,
		Input:           nearai.TextInput("Reply with the word ok."),
		MaxOutputTokens: openai.Int(1024),
		Store:           openai.Bool(false),
	}

	if err := runNonStreamingExample(ctx, client, params); err != nil {
		return err
	}
	return runStreamingExample(ctx, client, params)
}

func runNonStreamingExample(
	ctx context.Context,
	client *nearai.InferenceClient,
	params nearai.ResponsesNewParams,
) error {
	response, err := client.Responses.New(ctx, params)
	if err != nil {
		return err
	}
	verified, err := client.VerifyResponse(ctx, response.ID)
	if err != nil {
		return err
	}
	fmt.Printf("Verified %s response.\n", verified.SignatureKind)
	fmt.Println(response.OutputText())
	return nil
}

func runStreamingExample(
	ctx context.Context,
	client *nearai.InferenceClient,
	params nearai.ResponsesNewParams,
) error {
	stream := client.Responses.NewStreaming(ctx, params)
	defer stream.Close()
	var id string
	for stream.Next() {
		event := stream.Current()
		if event.Type == "response.created" {
			id = event.Response.ID
		}
		if event.Type == "response.output_text.delta" {
			fmt.Print(event.Delta)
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
