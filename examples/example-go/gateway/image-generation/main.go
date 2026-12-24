// Generate images through the Gateway and verify the receipt when present.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"time"

	"example.com/nearai-inference-example/internal/demo"
	nearai "github.com/nearai/inference-sdk/go"
)

func run() error {
	c, err := demo.ConfigurationForModel(false, "black-forest-labs/FLUX.2-klein-4B")
	if err != nil {
		return err
	}
	client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
		ClientOptions: nearai.ClientOptions{APIKey: c.Key, BaseURL: c.BaseURL},
		SigningAlgo:   c.Algo,
		E2EE:          true,
		OHTTP:         c.OHTTP,
	})
	if err != nil {
		return err
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	result, err := client.Images.Generate(ctx, nearai.ImageGenerateParams{
		Model:  c.Model,
		Prompt: "A small sailboat on a calm lake",
	})
	if err != nil {
		return err
	}
	if field, ok := result.JSON.ExtraFields["id"]; ok {
		var id string
		if err := json.Unmarshal([]byte(field.Raw()), &id); err != nil {
			return err
		}
		verified, err := client.VerifyResponse(ctx, id)
		if err != nil {
			return err
		}
		fmt.Printf("Verified %s response.\n", verified.SignatureKind)
	}
	fmt.Printf("Generated images: %d\n", len(result.Data))
	return nil
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
