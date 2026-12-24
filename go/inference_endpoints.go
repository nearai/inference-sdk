package nearai

import (
	"net/http"
	"strings"
)

// Routing and receipt signing are independent. Responses can pin a model key
// for routing and still require a Gateway signature.
type inferenceEndpoint struct {
	path                 string
	pinModelKey          bool
	requireGatewaySigner bool
}

var (
	chatEndpoint       = inferenceEndpoint{path: "chat/completions", pinModelKey: true, requireGatewaySigner: false}
	embeddingsEndpoint = inferenceEndpoint{path: "embeddings", pinModelKey: true, requireGatewaySigner: false}
	responsesEndpoint  = inferenceEndpoint{path: "responses", pinModelKey: true, requireGatewaySigner: true}
	messagesEndpoint   = inferenceEndpoint{path: "messages", pinModelKey: false, requireGatewaySigner: true}
	systemOneEndpoint  = inferenceEndpoint{path: "systemone", pinModelKey: true, requireGatewaySigner: false}

	inferenceEndpoints = [...]inferenceEndpoint{
		chatEndpoint, embeddingsEndpoint, responsesEndpoint, messagesEndpoint, systemOneEndpoint,
	}
)

func (c *inference) endpointFor(req *http.Request) (inferenceEndpoint, error) {
	if req.Method != http.MethodPost || req.Body == nil {
		return inferenceEndpoint{}, failure("api.invalid_input", nil)
	}
	target := *req.URL
	target.RawQuery = ""
	target.ForceQuery = false
	path, ok := strings.CutPrefix(target.String(), c.BaseURL())
	if ok {
		for _, endpoint := range inferenceEndpoints {
			if endpoint.path == path {
				return endpoint, nil
			}
		}
	}
	return inferenceEndpoint{}, failure("api.invalid_input", nil)
}
