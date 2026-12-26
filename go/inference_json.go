package nearai

import (
	"encoding/json"
	"strings"
)

// Validate all items before recording the exchange, including for raw HTTP.
func validBatch(endpoint inferenceEndpoint, value any) bool {
	items, ok := value.([]any)
	if !ok || len(items) == 0 {
		return false
	}
	for _, entry := range items {
		item, ok := entry.(map[string]any)
		if !ok {
			return false
		}
		switch endpoint {
		case embeddingsEndpoint:
			if !validEmbedding(item["embedding"]) {
				return false
			}
		case imagesEndpoint:
			if !nonBlank(item["url"]) && !nonBlank(item["b64_json"]) {
				return false
			}
		}
	}
	return true
}

func nonBlank(value any) bool {
	text, ok := value.(string)
	return ok && strings.TrimSpace(text) != ""
}

func validEmbedding(value any) bool {
	if nonBlank(value) {
		return true
	}
	vector, ok := value.([]any)
	if !ok || len(vector) == 0 {
		return false
	}
	for _, entry := range vector {
		n, ok := entry.(json.Number)
		if !ok {
			return false
		}
		if _, err := n.Float64(); err != nil {
			return false
		}
	}
	return true
}
