//go:build e2e

package e2e

import (
	"context"
	"testing"
	"time"

	nearai "github.com/nearai/inference-sdk/go"
	openai "github.com/openai/openai-go/v3"
)

func TestEmbeddings(t *testing.T) {
	for _, model := range selectedModels(t, "embeddings") {
		t.Run(model.ID, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 180*time.Second)
			defer cancel()
			client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
				ClientOptions: nearai.ClientOptions{APIKey: required(t, "NEARAI_API_KEY"), BaseURL: required(t, "NEARAI_BASE_URL")},
				E2EE:          true,
				SigningAlgo:   nearai.MLDSA65,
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
			if len(result.Data) != 2 || result.ID == "" {
				t.Fatal("expected two embeddings and a receipt ID")
			}
			for _, item := range result.Data {
				if len(item.Embedding) == 0 {
					t.Fatal("empty embedding")
				}
			}
			if err := retry(ctx, func() error {
				receipt, err := client.VerifyResponse(ctx, result.ID)
				if err != nil {
					return err
				}
				if receipt.ID != result.ID || receipt.SignatureKind != "provider_tee" || receipt.Signature.Signer.SigningAlgo != nearai.MLDSA65 {
					t.Fatal("unexpected embedding receipt")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
