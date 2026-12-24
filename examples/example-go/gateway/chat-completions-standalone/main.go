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
	connection := nearai.ClientOptions{APIKey: c.Key, BaseURL: c.BaseURL}
	deployment, err := nearai.VerifyDeployment(ctx, c.Model, nearai.PreflightOptions{
		ClientOptions:      connection,
		E2EE:               true,
		OHTTP:              c.OHTTP,
		SigningAlgo:        c.Algo,
		GoldenMeasurements: verifier,
	})
	if err != nil {
		return err
	}
	golden := deployment.GoldenMeasurements
	if golden == nil || deployment.Gateway == nil || deployment.ModelKey == nil {
		return fmt.Errorf("missing verified Gateway, model key or Golden Measurements result")
	}
	fmt.Printf("Verified the Gateway and %d model reports against Golden catalog %s.\n", len(golden.Models), golden.Digest)

	// Pin both inference and signature lookups to the verified Gateway.
	pinned, err := nearai.NewPinnedTransport(nil, deployment.Gateway.SPKIFingerprint)
	if err != nil {
		return err
	}
	defer pinned.CloseIdleConnections()
	connection.HTTPClient = &http.Client{Transport: pinned}
	verify := nearai.VerifyResponseOptions{
		ClientOptions: connection,
		Gateway:       deployment.Gateway,
		Models:        deployment.Models,
	}
	opts := nearai.StandaloneInferenceOptions{
		ClientOptions: connection,
		E2EE:          true,
		ModelKey:      deployment.ModelKey,
	}
	if c.OHTTP {
		transport, err := nearai.NewOHTTPTransport(deployment.OHTTPKeyConfig, c.BaseURL, pinned, nil)
		if err != nil {
			return err
		}
		// Only the inference requests use the relay.
		opts.HTTPClient = &http.Client{Transport: transport}
	}

	params := nearai.ChatCompletionsNewParams{
		Model:               c.Model,
		MaxCompletionTokens: openai.Int(1024),
		Messages:            []openai.ChatCompletionMessageParamUnion{openai.UserMessage("Reply with the word ok.")},
	}

	if err := runNonStreamingExample(ctx, params, opts, verify); err != nil {
		return err
	}
	return runStreamingExample(ctx, params, opts, verify)
}

func runNonStreamingExample(
	ctx context.Context,
	params nearai.ChatCompletionsNewParams,
	opts nearai.StandaloneInferenceOptions,
	verify nearai.VerifyResponseOptions,
) error {
	opts.Receipt = nearai.NewResponseReceipt()
	completion, err := nearai.NewChatCompletion(ctx, params, opts)
	if err != nil {
		return err
	}
	verified, err := nearai.VerifyResponse(ctx, opts.Receipt, verify)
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
	opts nearai.StandaloneInferenceOptions,
	verify nearai.VerifyResponseOptions,
) error {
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
	verified, err := nearai.VerifyResponse(ctx, opts.Receipt, verify)
	if err != nil {
		return err
	}
	fmt.Printf("Verified %s streaming response.\n", verified.SignatureKind)
	return nil
}
