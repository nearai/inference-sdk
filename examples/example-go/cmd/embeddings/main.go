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
	model := utils.ModelOr("Qwen/Qwen3-Embedding-0.6B")
	client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
		ClientOptions: nearai.ClientOptions{APIKey: apiKey, BaseURL: utils.BaseURL()},
		SigningAlgo:   nearai.MLDSA65,
		E2EE:          true,
	})
	if err != nil {
		return err
	}
	defer client.Close()

	result, err := client.Embeddings.New(ctx, nearai.EmbeddingNewParams{
		Model:          model,
		Input:          openai.EmbeddingNewParamsInputUnion{OfArrayOfStrings: []string{"hello", "world"}},
		EncodingFormat: openai.EmbeddingNewParamsEncodingFormatFloat,
	})
	if err != nil {
		return err
	}
	if _, err := client.VerifyResponse(ctx, result.ID); err != nil {
		return err
	}
	for _, item := range result.Data {
		fmt.Printf("Embedding %d has %d dimensions.\n", item.Index, len(item.Embedding))
	}
	return nil
}
