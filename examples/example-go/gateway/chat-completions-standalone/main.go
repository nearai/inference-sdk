package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"example.com/nearai-inference-example/internal/demo"
	nearai "github.com/nearai/inference-sdk/go"
	"github.com/openai/openai-go/v3"
)

func main() {
	c, err := demo.ConfigurationForModel("deepseek-ai/DeepSeek-V4.1-Flash-1017")
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	if err := run(ctx, c); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, c demo.Config) error {
	verifier, err := nearai.CreateDefaultGoldenMeasurementsVerifier()
	if err != nil {
		return err
	}
	opts := nearai.InferenceOptions{
		ClientOptions:      nearai.ClientOptions{APIKey: c.Key, BaseURL: c.BaseURL},
		E2EE:               true,
		OHTTP:              c.OHTTP,
		SigningAlgo:        c.Algo,
		GoldenMeasurements: verifier,
	}

	deployment, err := nearai.VerifyDeployment(ctx, c.Model, opts)
	if err != nil {
		return err
	}
	golden := deployment.GoldenMeasurements
	if golden == nil {
		return fmt.Errorf("missing Golden Measurements result")
	}
	fmt.Printf("Verified the Gateway and %d model reports against Golden catalog %s.\n", len(golden.Models), golden.Digest)

	params := nearai.ChatCompletionsNewParams{
		Model:               c.Model,
		MaxCompletionTokens: openai.Int(1024),
		Messages:            []openai.ChatCompletionMessageParamUnion{openai.UserMessage("Reply with the word ok.")},
	}

	// Each standalone Chat request verifies the deployment again.
	opts.Receipt = nearai.NewResponseReceipt()
	completion, err := nearai.NewChatCompletion(ctx, params, opts)
	if err != nil {
		return err
	}
	verified, err := nearai.VerifyResponse(ctx, opts.Receipt)
	if err != nil {
		return err
	}
	fmt.Printf("Verified %s response.\n", verified.SignatureKind)
	if len(completion.Choices) > 0 {
		fmt.Println(completion.Choices[0].Message.Content)
	}

	opts.Receipt = nearai.NewResponseReceipt()
	stream := nearai.NewChatCompletionStreaming(ctx, params, opts)
	defer stream.Close()
	// Streamed text is provisional until the stream ends and the receipt verifies.
	for stream.Next() {
		if choices := stream.Current().Choices; len(choices) > 0 {
			fmt.Print(choices[0].Delta.Content)
		}
	}
	if err := stream.Err(); err != nil {
		return err
	}
	fmt.Println()
	verified, err = nearai.VerifyResponse(ctx, opts.Receipt)
	if err != nil {
		return err
	}
	fmt.Printf("Verified %s streaming response.\n", verified.SignatureKind)
	return nil
}
