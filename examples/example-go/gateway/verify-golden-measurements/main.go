package main

import (
	"context"
	"fmt"
	"log"
	"os"

	nearai "github.com/nearai/inference-sdk/go"
)

func main() {
	if err := run(context.Background()); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	model := os.Getenv("NEARAI_MODEL")
	if model == "" {
		model = "z-ai/glm-5.3-flash"
	}
	verifier, err := nearai.CreateDefaultGoldenMeasurementsVerifier()
	if err != nil {
		return err
	}
	client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
		ClientOptions:      nearai.ClientOptions{BaseURL: os.Getenv("NEARAI_BASE_URL")},
		GoldenMeasurements: verifier,
	})
	if err != nil {
		return err
	}
	defer client.Close()

	result, err := client.Verify(ctx, model)
	if err != nil {
		return err
	}
	fmt.Printf("%+v\n", result.GoldenMeasurements)
	return nil
}
