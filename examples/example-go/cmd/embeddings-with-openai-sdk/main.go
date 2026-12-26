package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"time"

	"example.com/nearai-inference-example/internal/utils"
	nearai "github.com/nearai/inference-sdk/go"
	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/option"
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

	api := openai.NewClient(
		option.WithAPIKey(apiKey),
		option.WithBaseURL(client.BaseURL()),
		option.WithHTTPClient(client.HTTPClient()),
		option.WithMaxRetries(0),
	)
	result, err := api.Embeddings.New(ctx, openai.EmbeddingNewParams{
		Model:          model,
		Input:          openai.EmbeddingNewParamsInputUnion{OfArrayOfStrings: []string{"hello", "world"}},
		EncodingFormat: openai.EmbeddingNewParamsEncodingFormatFloat,
	})
	if err != nil {
		return err
	}
	// OpenAI Go keeps the decrypted ID in the extra response fields.
	var id string
	if err := json.Unmarshal([]byte(result.JSON.ExtraFields["id"].Raw()), &id); err != nil {
		return err
	}
	if _, err := client.VerifyResponse(ctx, id); err != nil {
		return err
	}
	for _, item := range result.Data {
		fmt.Printf("Embedding %d has %d dimensions.\n", item.Index, len(item.Embedding))
	}
	return nil
}
