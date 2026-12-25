package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"example.com/nearai-inference-example/internal/demo"
	nearai "github.com/nearai/inference-sdk/go"
	openai "github.com/openai/openai-go/v3"
)

func run() error {
	c, err := demo.ConfigurationForModel("Qwen/Qwen3-Embedding-0.6B")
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
	result, err := client.Embeddings.New(ctx, nearai.EmbeddingNewParams{
		Model:          c.Model,
		Input:          openai.EmbeddingNewParamsInputUnion{OfArrayOfStrings: []string{"hello", "world"}},
		EncodingFormat: openai.EmbeddingNewParamsEncodingFormatFloat,
	})
	if err != nil {
		return err
	}
	if result.ID != "" {
		verified, err := client.VerifyResponse(ctx, result.ID)
		if err != nil {
			return err
		}
		fmt.Printf("Verified %s response.\n", verified.SignatureKind)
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
