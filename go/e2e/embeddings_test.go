//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	nearai "github.com/nearai/inference-sdk/go"
	"github.com/openai/openai-go/v3"
)

func TestEmbeddings(t *testing.T) {
	for _, model := range selectedModels(t, "embeddings") {
		t.Run(model.ID, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 180*time.Second)
			defer cancel()
			client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
				MaxRetries:    2,
				ClientOptions: nearai.ClientOptions{APIKey: required(t, "NEARAI_API_KEY"), BaseURL: required(t, "NEARAI_BASE_URL")},
				SigningAlgo:   nearai.Ed25519,
				E2EE:          false,
				OHTTP:         false,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			result, err := client.Embeddings.New(ctx, nearai.EmbeddingsNewParams{
				Model:          model.ID,
				Input:          openai.EmbeddingNewParamsInputUnion{OfString: openai.String("hello")},
				EncodingFormat: openai.EmbeddingNewParamsEncodingFormatFloat,
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Data) != 1 || len(result.Data[0].Embedding) == 0 {
				t.Fatal("expected one nonempty embedding vector")
			}
			field, ok := result.JSON.ExtraFields["id"]
			if !ok {
				return
			}
			var id string
			if err := json.Unmarshal([]byte(field.Raw()), &id); err != nil || id == "" {
				t.Fatal("invalid embedding receipt ID")
			}
		})
	}
}
