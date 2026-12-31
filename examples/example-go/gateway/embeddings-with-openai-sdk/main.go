package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"time"

	"example.com/nearai-inference-example/internal/demo"
	nearai "github.com/nearai/inference-sdk/go"
	openai "github.com/openai/openai-go/v3"
	openaioption "github.com/openai/openai-go/v3/option"
)

func run() error {
	c, err := demo.ConfigurationForModel("Qwen/Qwen3-Embedding-0.6B")
	if err != nil {
		return err
	}

	client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
		ClientOptions: nearai.ClientOptions{APIKey: c.Key, BaseURL: c.BaseURL},
		SigningAlgo:   nearai.MLDSA65,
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
	if field, ok := result.JSON.ExtraFields["id"]; ok {
		var id string
		if err := json.Unmarshal([]byte(field.Raw()), &id); err != nil {
			return err
		}
		receipt, err := client.VerifyResponse(ctx, id)
		if err != nil {
			return err
		}
		fmt.Printf("Verified %s response.\n", receipt.SignatureKind)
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
