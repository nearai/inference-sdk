package nearai

import (
	"net/http"
	"strings"
)

type inferenceEndpoint string

const (
	chatEndpoint       inferenceEndpoint = "chat/completions"
	embeddingsEndpoint inferenceEndpoint = "embeddings"
	responsesEndpoint  inferenceEndpoint = "responses"
	messagesEndpoint   inferenceEndpoint = "messages"
	systemOneEndpoint  inferenceEndpoint = "systemone"
)

func (e inferenceEndpoint) gatewayOnly() bool {
	return e == messagesEndpoint || e == responsesEndpoint
}

func (c *inference) endpointFor(req *http.Request) (inferenceEndpoint, error) {
	if req.Method != http.MethodPost || req.Body == nil {
		return "", failure("api.invalid_input", nil)
	}
	target := *req.URL
	target.RawQuery = ""
	target.ForceQuery = false
	path, ok := strings.CutPrefix(target.String(), c.BaseURL())
	if ok {
		endpoint := inferenceEndpoint(path)
		switch endpoint {
		case chatEndpoint, embeddingsEndpoint, responsesEndpoint, messagesEndpoint, systemOneEndpoint:
			return endpoint, nil
		}
	}
	return "", failure("api.invalid_input", nil)
}
