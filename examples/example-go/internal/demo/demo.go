// Package demo shares configuration and response handling for the runnable examples.
package demo

import (
	"context"
	"fmt"
	"os"
	"strings"

	nearai "github.com/nearai/inference-sdk/go"
	openai "github.com/openai/openai-go/v3"
	openaioption "github.com/openai/openai-go/v3/option"
)

type Config struct {
	Key, BaseURL, Model string
	Algo                nearai.SigningAlgo
	OHTTP               bool
}

func Configuration() (Config, error) {
	return ConfigurationForModel("z-ai/glm-5.3-flash")
}

func ConfigurationForModel(defaultModel string) (Config, error) {
	c := Config{
		Key:     os.Getenv("NEARAI_API_KEY"),
		BaseURL: os.Getenv("NEARAI_BASE_URL"),
		Model:   os.Getenv("NEARAI_MODEL"),
		Algo:    nearai.SigningAlgo(os.Getenv("NEARAI_SIGNING_ALGO")),
		OHTTP:   os.Getenv("NEARAI_OHTTP") == "true",
	}
	if c.Key == "" {
		return c, fmt.Errorf("NEARAI_API_KEY is required")
	}
	if c.BaseURL == "" {
		c.BaseURL = nearai.DefaultBaseURL
	}
	if c.Model == "" {
		c.Model = defaultModel
	}
	if c.Algo == "" {
		c.Algo = nearai.Ed25519
	}
	if c.Algo != nearai.Ed25519 && c.Algo != nearai.ECDSA {
		return c, fmt.Errorf("NEARAI_SIGNING_ALGO must be ed25519 or ecdsa")
	}
	c.BaseURL = strings.TrimRight(c.BaseURL, "/") + "/"
	return c, nil
}

// RunIntegrated uses the verified transport for both JSON and SSE.
func RunIntegrated(ctx context.Context, c Config) error {
	return runChatExample(ctx, c, false)
}

// RunOpenAI covers the official OpenAI SDK through the verified Gateway transport.
func RunOpenAI(ctx context.Context, c Config) error {
	return runChatExample(ctx, c, true)
}

func runChatExample(ctx context.Context, c Config, official bool) error {
	connection := nearai.ClientOptions{APIKey: c.Key, BaseURL: c.BaseURL}
	client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
		ClientOptions: connection, SigningAlgo: c.Algo, OHTTP: c.OHTTP, E2EE: true,
	})
	if err != nil {
		return err
	}
	defer client.Close()
	if !official {
		if _, err := client.VerifyDeployment(ctx, c.Model); err != nil {
			return err
		}
	}
	completions := client.Chat.Completions
	const prompt = "Reply with the word ok."
	if official {
		ai := openai.NewClient(
			openaioption.WithAPIKey(c.Key),
			openaioption.WithBaseURL(client.BaseURL()),
			openaioption.WithHTTPClient(client.HTTPClient()),
			openaioption.WithMaxRetries(0),
		)
		completions = &ai.Chat.Completions
	}
	params := nearai.ChatCompletionsNewParams{
		Model: c.Model, MaxCompletionTokens: openai.Int(1024),
		Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage(prompt)},
	}
	completion, err := completions.New(ctx, params)
	if err != nil {
		return err
	}
	verified, err := client.VerifyResponse(ctx, completion.ID)
	if err != nil {
		return err
	}
	fmt.Printf("Verified %s response.\n", verified.SignatureKind)
	text := ""
	if len(completion.Choices) > 0 {
		text = completion.Choices[0].Message.Content
	}
	fmt.Println(text)
	stream := completions.NewStreaming(ctx, params)
	defer stream.Close()
	id := ""
	for stream.Next() {
		chunk := stream.Current()
		if chunk.ID != "" {
			id = chunk.ID
		}
		if len(chunk.Choices) > 0 {
			fmt.Print(chunk.Choices[0].Delta.Content)
		}
	}
	fmt.Println()
	if err = stream.Err(); err != nil {
		return err
	}
	if id == "" {
		return fmt.Errorf("stream returned no completion ID")
	}
	verified, err = client.VerifyResponse(ctx, id)
	if err != nil {
		return err
	}
	fmt.Printf("Verified %s streaming response.\n", verified.SignatureKind)
	return nil
}
