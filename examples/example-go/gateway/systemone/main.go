package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"time"

	"example.com/nearai-inference-example/internal/demo"
	nearai "github.com/nearai/inference-sdk/go"
	"github.com/nearai/inference-sdk/go/typesafe"
)

func run() error {
	c, err := demo.ConfigurationForModel(false, "")
	if err != nil {
		return err
	}
	if c.Model == "" {
		return fmt.Errorf("NEARAI_MODEL is required")
	}
	imagePath := os.Getenv("NEARAI_IMAGE_PATH")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	client, err := nearai.NewInferenceClient(nearai.InferenceOptions{ClientOptions: nearai.ClientOptions{APIKey: c.Key, BaseURL: c.BaseURL}, SigningAlgo: c.Algo})
	if err != nil {
		return err
	}
	defer client.Close()
	request := typesafe.SystemOneParams{
		Model: c.Model,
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
	if imagePath != "" {
		image, err := os.ReadFile(imagePath)
		if err != nil {
			return err
		}
		request = typesafe.SystemOneParams{
			Model: c.Model,
			State: map[string]string{"photo": "<photo>"},
			Assets: map[string]typesafe.SystemOneImageAsset{
				"<photo>": {Type: "image", Format: typesafe.SystemOnePNG, DataBase64: base64.StdEncoding.EncodeToString(image)},
			},
			Questions: typesafe.SystemOneQuestions{
				"region": typesafe.SystemOneBoxQuestion{Instructions: "the main object in `photo`"},
			},
		}
	}
	result, err := client.SystemOne(ctx, request)
	if err != nil {
		return err
	}
	receipt, err := client.VerifyResponse(ctx, result.DecisionID)
	if err != nil {
		return err
	}
	fmt.Printf("Verified %s receipt %s.\n", receipt.SignatureKind, result.DecisionID)
	output, err := json.MarshalIndent(map[string]any{"answers": result.Answers, "usage": result.Usage}, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(output))
	return nil
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
