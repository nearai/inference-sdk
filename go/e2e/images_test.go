//go:build e2e

package e2e

import (
	"context"
	"testing"
	"time"

	nearai "github.com/nearai/inference-sdk/go"
)

func TestImages(t *testing.T) {
	for _, model := range selectedModels(t, "images") {
		t.Run(model.ID, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 180*time.Second)
			defer cancel()
			client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
				ClientOptions: nearai.ClientOptions{APIKey: required(t, "NEARAI_API_KEY"), BaseURL: required(t, "NEARAI_BASE_URL")},
				E2EE:          true,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			result, err := client.Images.Generate(ctx, nearai.ImageGenerateParams{
				Model:  model.ID,
				Prompt: "A small sailboat on a calm lake",
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Data) != 1 || result.ID == "" {
				t.Fatal("expected one image and a receipt ID")
			}
			if err := retryReceipt(ctx, func() error {
				receipt, err := client.VerifyResponse(ctx, result.ID)
				if err != nil {
					return err
				}
				if receipt.ID != result.ID || receipt.SignatureKind != "provider_tee" || receipt.Signature.Signer.SigningAlgo != nearai.Ed25519 {
					t.Fatal("unexpected image receipt")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
