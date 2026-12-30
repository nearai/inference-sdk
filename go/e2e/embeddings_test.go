//go:build e2e

package e2e

import (
	"context"
	"slices"
	"testing"
	"time"

	nearai "github.com/nearai/inference-sdk/go"
	openai "github.com/openai/openai-go/v3"
)

func TestEmbeddings(t *testing.T) {
	cases := readCases(t)
	for _, model := range selectedModels(t, "embeddings") {
		for _, mode := range cases.Embeddings {
			t.Run(mode.ID+"/"+model.ID, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 180*time.Second)
				defer cancel()
				client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
					ClientOptions: nearai.ClientOptions{APIKey: required(t, "NEARAI_API_KEY"), BaseURL: required(t, "NEARAI_BASE_URL")},
					SigningAlgo:   mode.Algo,
					E2EE:          mode.E2EE,
				})
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
				result, err := client.Embeddings.New(ctx, nearai.EmbeddingNewParams{
					Model: model.ID,
					Input: openai.EmbeddingNewParamsInputUnion{OfArrayOfStrings: []string{"hello", "world"}},
				})
				if err != nil {
					t.Fatal(err)
				}
				indices := make([]int64, len(result.Data))
				for i, item := range result.Data {
					if !item.JSON.Index.Valid() {
						t.Fatal("missing embedding index")
					}
					indices[i] = item.Index
					if len(item.Embedding) == 0 {
						t.Fatal("empty embedding")
					}
				}
				slices.Sort(indices)
				if !slices.Equal(indices, []int64{0, 1}) {
					t.Fatalf("embedding indices = %v, want [0 1]", indices)
				}
				if result.ID == "" {
					t.Fatal("missing receipt ID")
				}
				if err := retryReceipt(ctx, func() error {
					receipt, err := client.VerifyResponse(ctx, result.ID)
					if err != nil {
						return err
					}
					if receipt.ID != result.ID {
						t.Fatal("receipt ID does not match the embedding response")
					}
					if receipt.SignatureKind != mode.SignatureKind {
						t.Fatalf("receipt kind = %s, want %s", receipt.SignatureKind, mode.SignatureKind)
					}
					if algo := receipt.Signature.Signer.SigningAlgo; algo != mode.Algo {
						t.Fatalf("signing algorithm = %s, want %s", algo, mode.Algo)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}
