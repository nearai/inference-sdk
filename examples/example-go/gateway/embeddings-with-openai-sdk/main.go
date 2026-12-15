package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"example.com/nearai-inference-example/internal/demo"
	nearai "github.com/nearai/inference-sdk/go"
	openai "github.com/openai/openai-go/v3"
	openaioption "github.com/openai/openai-go/v3/option"
)

func run() error {
	c, err := demo.ConfigurationForModel(false, "Qwen/Qwen3-Embedding-0.6B")
	if err != nil {
		return err
	}

	client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
		ClientOptions: nearai.ClientOptions{APIKey: c.Key, BaseURL: c.BaseURL},
		SigningAlgo:   c.Algo,
		OHTTP:         c.OHTTP,
		E2EE:          true,
	})
	if err != nil {
		return err
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	api := openai.NewClient(
		openaioption.WithAPIKey(c.Key),
		openaioption.WithBaseURL(client.BaseURL()),
		openaioption.WithHTTPClient(client.HTTPClient()),
		openaioption.WithMaxRetries(0),
	)
	result, err := api.Embeddings.New(ctx, openai.EmbeddingNewParams{
		Model:          c.Model,
		Input:          openai.EmbeddingNewParamsInputUnion{OfArrayOfStrings: []string{"hello", "world"}},
		EncodingFormat: openai.EmbeddingNewParamsEncodingFormatFloat,
	})
	if err != nil {
		return err
	}
	for _, item := range result.Data {
		fmt.Printf("Embedding %d: %d dimensions\n", item.Index, len(item.Embedding))
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
