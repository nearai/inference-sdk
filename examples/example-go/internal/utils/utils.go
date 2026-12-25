// Package utils provides configuration and Chat input for the examples.
package utils

import (
	"errors"
	"os"

	nearai "github.com/nearai/inference-sdk/go"
	"github.com/openai/openai-go/v3"
)

func APIKey() (string, error) {
	key := os.Getenv("NEARAI_API_KEY")
	if key == "" {
		return "", errors.New("NEARAI_API_KEY is required")
	}
	return key, nil
}

func BaseURL() string {
	if url := os.Getenv("NEARAI_BASE_URL"); url != "" {
		return url
	}
	return nearai.DefaultBaseURL
}

func ModelOr(fallback string) string {
	if model := os.Getenv("NEARAI_MODEL"); model != "" {
		return model
	}
	return fallback
}

func ChatParams(model string) nearai.ChatCompletionsNewParams {
	return nearai.ChatCompletionsNewParams{
		Model:               model,
		Messages:            []openai.ChatCompletionMessageParamUnion{openai.UserMessage("Reply with the word ok.")},
		MaxCompletionTokens: openai.Int(1024),
	}
}
