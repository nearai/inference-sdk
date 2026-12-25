package main

import (
	"context"
	"flag"
	"fmt"
	"log"

	"example.com/nearai-inference-example/internal/utils"
	nearai "github.com/nearai/inference-sdk/go"
)

func main() {
	chat := flag.Bool("chat", false, "send a Chat request after verification")
	flag.Parse()
	if err := run(context.Background(), *chat); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, chat bool) error {
	var apiKey string
	if chat {
		var err error
		apiKey, err = utils.APIKey()
		if err != nil {
			return err
		}
	}
	model := utils.ModelOr("deepseek-ai/DeepSeek-V4.1-Flash-1017")
	verifier, err := nearai.CreateDefaultGoldenMeasurementsVerifier()
	if err != nil {
		return err
	}
	client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
		ClientOptions:      nearai.ClientOptions{APIKey: apiKey, BaseURL: utils.BaseURL()},
		GoldenMeasurements: verifier,
	})
	if err != nil {
		return err
	}
	defer client.Close()

	result, err := client.VerifyDeployment(ctx, model)
	if err != nil {
		return err
	}
	if result.GoldenMeasurements == nil {
		return fmt.Errorf("missing Golden Measurements result")
	}
	fmt.Printf("%+v\n", result.GoldenMeasurements)
	if !chat {
		return nil
	}

	completion, err := client.Chat.Completions.New(ctx, utils.ChatParams(model))
	if err != nil {
		return err
	}
	verified, err := client.VerifyResponse(ctx, completion.ID)
	if err != nil {
		return err
	}
	fmt.Printf("Verified %s response.\n", verified.SignatureKind)
	if len(completion.Choices) > 0 {
		fmt.Print(completion.Choices[0].Message.Content)
	}
	fmt.Println()
	return nil
}
