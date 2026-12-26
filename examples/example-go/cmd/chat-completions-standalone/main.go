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

	// 2. Send an encrypted Chat request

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
	receipt := nearai.NewResponseReceipt()
	completion, err := nearai.NewChatCompletion(ctx, utils.ChatParams(model), nearai.ChatCompletionOptions{
		ClientOptions: connection,
		ModelKey:      deployment.ModelKey,
		E2EE:          true,
		Receipt:       receipt,
	})
	if err != nil {
		return err
	}

	// 3. Verify the response signature

	verified, err := nearai.VerifyResponse(ctx, receipt, nearai.VerifyResponseOptions{
		ClientOptions: connection,
		Gateway:       deployment.Gateway,
		Models:        deployment.Models,
	})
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
