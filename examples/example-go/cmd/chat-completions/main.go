package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"example.com/nearai-inference-example/internal/utils"
	nearai "github.com/nearai/inference-sdk/go"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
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
		E2EE:          true,
	})
	if err != nil {
		return err
	}
	defer client.Close()

	if _, err := client.VerifyDeployment(ctx, model); err != nil {
		return err
	}

	if err := runNonStreamingExample(ctx, client, model); err != nil {
		return err
	}
	return runStreamingExample(ctx, client, model)
}

func runNonStreamingExample(ctx context.Context, client *nearai.InferenceClient, model string) error {
	completion, err := client.Chat.Completions.New(ctx, utils.ChatParams(model))
	if err != nil {
		return err
	}
	verified, err := client.VerifyResponse(ctx, completion.ID)
	if err != nil {
		return err
	}
	fmt.Printf("Verified %s response.\n", verified.SignatureKind)
	if len(completion.Choices) > 0 {
		fmt.Print(completion.Choices[0].Message.Content)
	}
	fmt.Println()
	return nil
}

func runStreamingExample(ctx context.Context, client *nearai.InferenceClient, model string) error {
	stream := client.Chat.Completions.NewStreaming(ctx, utils.ChatParams(model))
	defer stream.Close()
	var id string
	for stream.Next() {
		chunk := stream.Current()
		if chunk.ID != "" {
			id = chunk.ID
		}
		if len(chunk.Choices) > 0 {
			fmt.Print(chunk.Choices[0].Delta.Content)
		}
	}
	fmt.Println()
	if err := stream.Err(); err != nil {
		return err
	}
	if id == "" {
		return fmt.Errorf("stream returned no completion ID")
	}
	verified, err := client.VerifyResponse(ctx, id)
	if err != nil {
		return err
	}
	fmt.Printf("Verified %s streaming response.\n", verified.SignatureKind)
	return nil
}
