//go:build e2e

package e2e

import (
	"context"
	"testing"
	"time"

	nearai "github.com/nearai/inference-sdk/go"
	"github.com/nearai/inference-sdk/go/typesafe"
)

func TestSystemOne(t *testing.T) {
	models := selectedModels(t, "systemone")
	for _, algo := range readCases(t).SystemOne {
		for _, model := range models {
			t.Run(string(algo)+"/"+model.ID, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
				defer cancel()
				client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
					MaxRetries:    2,
					ClientOptions: nearai.ClientOptions{APIKey: required(t, "NEARAI_API_KEY"), BaseURL: required(t, "NEARAI_BASE_URL")},
					SigningAlgo:   algo,
				})
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
				result, err := client.SystemOne(ctx, systemOneRequest(model.ID))
				if err != nil {
					t.Fatal(err)
				}
				if result.DecisionID == "" {
					t.Fatal("missing decision ID")
				}
				var receipt nearai.VerifiedCompletionResult
				if err = retry(ctx, func() error { var e error; receipt, e = client.VerifyResponse(ctx, result.DecisionID); return e }); err != nil {
					t.Fatal(err)
				}
				if receipt.ID != result.DecisionID || receipt.SignatureKind != "gateway" || receipt.Signature.Signer.SigningAlgo != algo || receipt.Attestation == nil || receipt.Attestation.SPKIFingerprint == "" {
					t.Fatal("expected TLS-bound Gateway receipt")
				}
				team, ok := result.Answers["team"].(typesafe.SystemOneChoiceAnswer)
				if result.Model == "" || !ok || (team.Choice != "billing" && team.Choice != "support") {
					t.Fatal("incomplete choice answer")
				}
				if _, ok := result.Answers["billing"].(typesafe.SystemOneNoulAnswer); !ok {
					t.Fatal("missing billing answer")
				}
				if _, ok := result.Answers["urgency"].(typesafe.SystemOneScoreAnswer); !ok {
					t.Fatal("missing urgency answer")
				}
			})
		}
	}
}

func systemOneRequest(model string) typesafe.SystemOneParams {
	return typesafe.SystemOneParams{
		Model: model,
		State: map[string]string{"message": "I was charged twice for my subscription. Please help."},
		Questions: typesafe.SystemOneQuestions{
			"billing": typesafe.SystemOneNoulQuestion{Instructions: "Is this about billing?"},
			"team": typesafe.SystemOneChoiceQuestion{
				Instructions: "Which team should handle this?",
				Criteria: map[string]typesafe.SystemOneContent{
					"billing": "Payments and subscriptions", "support": "Technical issues",
				},
			},
			"urgency": typesafe.SystemOneScoreQuestion{
				Instructions: "How urgent is this request?",
				Criteria:     []typesafe.SystemOneContent{"Routine", "Needs prompt attention", "Critical"},
			},
		},
	}
}
