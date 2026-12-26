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
	model := utils.ModelOr("black-forest-labs/FLUX.2-klein-4B")
	client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
		ClientOptions: nearai.ClientOptions{APIKey: apiKey, BaseURL: utils.BaseURL()},
		E2EE:          true,
	})
	if err != nil {
		return err
	}
	defer client.Close()

	result, err := client.Images.Generate(ctx, nearai.ImageGenerateParams{
		Model:  model,
		Prompt: "A small sailboat on a calm lake",
	})
	if err != nil {
		return err
	}
	if _, err := client.VerifyResponse(ctx, result.ID); err != nil {
		return err
	}
	fmt.Printf("Generated images: %d\n", len(result.Data))
	return nil
}
