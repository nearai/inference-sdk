package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"time"

	"example.com/nearai-inference-example/internal/utils"
	nearai "github.com/nearai/inference-sdk/go"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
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
	model := utils.ModelOr("deepseek-ai/DeepSeek-V4.1-Flash-1017")
	baseURL := utils.BaseURL()

	// 1. Verify the deployment

	verifier, err := nearai.CreateDefaultGoldenMeasurementsVerifier()
	if err != nil {
		return err
	}
	deployment, err := nearai.VerifyDeployment(ctx, model, nearai.VerifyDeploymentOptions{
		ClientOptions:      nearai.ClientOptions{BaseURL: baseURL},
		GoldenMeasurements: verifier,
	})
	if err != nil {
		return err
	}
	golden := deployment.GoldenMeasurements
	if golden == nil {
		return fmt.Errorf("missing Golden Measurements result")
	}
	fmt.Printf("Verified the Gateway and %d model reports against Golden catalog %s.\n",
		len(golden.Models), golden.Digest)
	if deployment.Gateway == nil || deployment.Gateway.SPKIFingerprint == "" {
		return fmt.Errorf("missing verified Gateway TLS pin")
	}
	if deployment.ModelKey == nil {
		return fmt.Errorf("missing verified model key")
	}

	// Pin both inference and signature lookups to the verified Gateway.
	pinned, err := nearai.NewPinnedTransport(nil, deployment.Gateway.SPKIFingerprint)
	if err != nil {
		return err
	}
	defer pinned.CloseIdleConnections()
	connection := nearai.ClientOptions{
		APIKey:     apiKey,
		BaseURL:    baseURL,
		HTTPClient: &http.Client{Transport: pinned},
	}

	options := nearai.ChatCompletionOptions{
		ClientOptions: connection,
		E2EE:          true,
		ModelKey:      deployment.ModelKey,
	}
	verification := nearai.VerifyResponseOptions{
		ClientOptions: connection,
		Gateway:       deployment.Gateway,
		Models:        deployment.Models,
	}

	// Reuse the deployment for both requests. Each gets its own receipt.
	if err := runNonStreamingExample(ctx, model, options, verification); err != nil {
		return err
	}
	return runStreamingExample(ctx, model, options, verification)
}

func runNonStreamingExample(
	ctx context.Context,
	model string,
	options nearai.ChatCompletionOptions,
	verification nearai.VerifyResponseOptions,
) error {
	// 2. Send an encrypted Chat request

	options.Receipt = nearai.NewResponseReceipt()
	completion, err := nearai.NewChatCompletion(ctx, utils.ChatParams(model), options)
	if err != nil {
		return err
	}

	// 3. Verify the response signature

	verified, err := nearai.VerifyResponse(ctx, options.Receipt, verification)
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

func runStreamingExample(
	ctx context.Context,
	model string,
	options nearai.ChatCompletionOptions,
	verification nearai.VerifyResponseOptions,
) error {
	// 2. Send an encrypted Chat request

	options.Receipt = nearai.NewResponseReceipt()
	stream := nearai.NewChatCompletionStreaming(ctx, utils.ChatParams(model), options)
	defer stream.Close()

	// Streamed text is provisional until the stream ends and the receipt verifies.
	for stream.Next() {
		if choices := stream.Current().Choices; len(choices) > 0 {
			fmt.Print(choices[0].Delta.Content)
		}
	}
	fmt.Println()
	if err := stream.Err(); err != nil {
		return err
	}

	// 3. Verify the response signature

	verified, err := nearai.VerifyResponse(ctx, options.Receipt, verification)
	if err != nil {
		return err
	}
	fmt.Printf("Verified %s streaming response.\n", verified.SignatureKind)
	return nil
}
