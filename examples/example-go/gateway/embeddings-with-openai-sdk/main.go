package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"time"

	"example.com/nearai-inference-example/internal/demo"
	nearai "github.com/nearai/inference-sdk/go"
	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/option"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	c, err := demo.ConfigurationForModel("Qwen/Qwen3-Embedding-0.6B")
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

	api := openai.NewClient(
		option.WithAPIKey(c.Key),
		option.WithBaseURL(client.BaseURL()),
		option.WithHTTPClient(client.HTTPClient()),
		option.WithMaxRetries(0),
	)
	result, err := api.Embeddings.New(ctx, openai.EmbeddingNewParams{
		Model:          c.Model,
		Input:          openai.EmbeddingNewParamsInputUnion{OfArrayOfStrings: []string{"hello", "world"}},
		EncodingFormat: openai.EmbeddingNewParamsEncodingFormatFloat,
	})
	if err != nil {
		return err
	}
	// OpenAI Go exposes the optional receipt ID as an extra response field.
	if field, ok := result.JSON.ExtraFields["id"]; ok {
		var id string
		if err := json.Unmarshal([]byte(field.Raw()), &id); err != nil {
			return err
		}
		if id == "" {
			return fmt.Errorf("invalid embedding receipt ID")
		}
		if _, err := client.VerifyResponse(ctx, id); err != nil {
			return err
		}
	}
	for _, item := range result.Data {
		fmt.Printf("Embedding %d has %d dimensions.\n", item.Index, len(item.Embedding))
	}
	return nil
}
