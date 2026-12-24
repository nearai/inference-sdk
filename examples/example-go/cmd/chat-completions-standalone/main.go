package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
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
	deployment, err := nearai.VerifyDeployment(ctx, c.Model, nearai.PreflightOptions{
		ClientOptions:      nearai.ClientOptions{BaseURL: c.BaseURL},
		GoldenMeasurements: verifier,
	})
	if err != nil {
		return err
	}
	if deployment.GoldenMeasurements == nil || deployment.Gateway == nil || deployment.ModelKey == nil {
		return fmt.Errorf("missing verified Gateway, model key or Golden Measurements result")
	}
	fmt.Printf("Verified the Gateway and %d model reports against Golden catalog %s.\n",
		len(deployment.GoldenMeasurements.Models), deployment.GoldenMeasurements.Digest)

	// Pin both inference and signature lookups to the verified Gateway.
	pinned, err := nearai.NewPinnedTransport(nil, deployment.Gateway.SPKIFingerprint)
	if err != nil {
		return err
	}
	defer pinned.CloseIdleConnections()
	connection := nearai.ClientOptions{
		APIKey: c.Key, BaseURL: c.BaseURL, HTTPClient: &http.Client{Transport: pinned},
	}
	params := nearai.ChatCompletionsNewParams{
		Model:               c.Model,
		MaxCompletionTokens: openai.Int(1024),
		Messages:            []openai.ChatCompletionMessageParamUnion{openai.UserMessage("Reply with the word ok.")},
	}

	if err := runNonStreamingExample(ctx, params, connection, deployment); err != nil {
		return err
	}
	return runStreamingExample(ctx, params, connection, deployment)
}

func runNonStreamingExample(
	ctx context.Context,
	params nearai.ChatCompletionsNewParams,
	connection nearai.ClientOptions,
	deployment nearai.AttestationVerificationResult,
) error {
	receipt := nearai.NewResponseReceipt()
	completion, err := nearai.NewChatCompletion(ctx, params, nearai.ChatCompletionOptions{
		ClientOptions: connection,
		E2EE:          true,
		ModelKey:      deployment.ModelKey,
		Receipt:       receipt,
	})
	if err != nil {
		return err
	}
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
		fmt.Println(completion.Choices[0].Message.Content)
	}
	return nil
}

func runStreamingExample(
	ctx context.Context,
	params nearai.ChatCompletionsNewParams,
	connection nearai.ClientOptions,
	deployment nearai.AttestationVerificationResult,
) error {
	receipt := nearai.NewResponseReceipt()
	stream := nearai.NewChatCompletionStreaming(ctx, params, nearai.ChatCompletionOptions{
		ClientOptions: connection,
		E2EE:          true,
		ModelKey:      deployment.ModelKey,
		Receipt:       receipt,
	})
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

	// Fetch the signature separately so VerifyResponse can run offline.
	id, err := receipt.ID()
	if err != nil {
		return err
	}
	signature, err := nearai.FetchCompletionSignature(ctx, id, connection, deployment.Gateway.Signer.SigningAlgo)
	if err != nil {
		return err
	}
	verified, err := nearai.VerifyResponse(ctx, receipt, nearai.VerifyResponseOptions{
		Signature: &signature,
		Gateway:   deployment.Gateway,
		Models:    deployment.Models,
	})
	if err != nil {
		return err
	}
	fmt.Printf("Verified %s streaming response.\n", verified.SignatureKind)
	return nil
}
