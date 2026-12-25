package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"time"

	"example.com/nearai-inference-example/internal/utils"
	nearai "github.com/nearai/inference-sdk/go"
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
	model := os.Getenv("NEARAI_MODEL")
	if model == "" {
		return fmt.Errorf("NEARAI_MODEL is required")
	}
	imagePath := os.Getenv("NEARAI_IMAGE_PATH")
	client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
		ClientOptions: nearai.ClientOptions{APIKey: apiKey, BaseURL: utils.BaseURL()},
	})
	if err != nil {
		return err
	}
	defer client.Close()
	request := nearai.SystemOneParams{
		Model: model,
		State: map[string]string{"message": "I was charged twice for my subscription. Please help."},
		Questions: nearai.SystemOneQuestions{
			"billing": nearai.SystemOneNoulQuestion{Instructions: "Is this about billing?"},
			"team": nearai.SystemOneChoiceQuestion{
				Instructions: "Which team should handle this?",
				Criteria: map[string]nearai.SystemOneContent{
					"billing": "Payments and subscriptions", "support": "Technical issues",
				},
			},
			"urgency": nearai.SystemOneScoreQuestion{
				Instructions: "How urgent is this request?",
				Criteria:     []nearai.SystemOneContent{"Routine", "Needs prompt attention", "Critical"},
			},
		},
	}
	if imagePath != "" {
		image, err := os.ReadFile(imagePath)
		if err != nil {
			return err
		}
		request = nearai.SystemOneParams{
			Model: model,
			State: map[string]string{"photo": "<photo>"},
			Assets: map[string]nearai.SystemOneImageAsset{
				"<photo>": {Type: "image", Format: nearai.SystemOnePNG, DataBase64: base64.StdEncoding.EncodeToString(image)},
			},
			Questions: nearai.SystemOneQuestions{
				"region": nearai.SystemOneBoxQuestion{Instructions: "the main object in `photo`"},
			},
		}
	}
	result, err := client.SystemOne(ctx, request)
	if err != nil {
		return err
	}
	verified, err := client.VerifyResponse(ctx, result.DecisionID)
	if err != nil {
		return err
	}
	fmt.Printf("Verified %s receipt %s.\n", verified.SignatureKind, result.DecisionID)
	output, err := json.MarshalIndent(map[string]any{"answers": result.Answers, "usage": result.Usage}, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(output))
	return nil
}
