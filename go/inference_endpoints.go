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
	pqOnly               bool
	// These non-streaming routes use Inference-Id for plaintext PQ receipts.
	headerReceipt bool
}

var (
	chatEndpoint       = inferenceEndpoint{path: "chat/completions", pinModelKey: true, requireGatewaySigner: false}
	embeddingsEndpoint = inferenceEndpoint{path: "embeddings", pinModelKey: true, headerReceipt: true}
	textEndpoint       = inferenceEndpoint{path: "completions", pqOnly: true, requireGatewaySigner: true}
	rerankEndpoint     = inferenceEndpoint{path: "rerank", pqOnly: true, pinModelKey: true, headerReceipt: true}
	scoreEndpoint      = inferenceEndpoint{path: "score", pqOnly: true, pinModelKey: true, headerReceipt: true}
	imagesEndpoint     = inferenceEndpoint{path: "images/generations", pqOnly: true, pinModelKey: true, headerReceipt: true}
	responsesEndpoint  = inferenceEndpoint{path: "responses", pinModelKey: true, requireGatewaySigner: true}
	messagesEndpoint   = inferenceEndpoint{path: "messages", pinModelKey: false, requireGatewaySigner: true}
	systemOneEndpoint  = inferenceEndpoint{path: "systemone", pinModelKey: true, requireGatewaySigner: false}

	inferenceEndpoints = [...]inferenceEndpoint{
		chatEndpoint, embeddingsEndpoint, responsesEndpoint, messagesEndpoint, systemOneEndpoint,
		textEndpoint, rerankEndpoint, scoreEndpoint, imagesEndpoint,
	}
)

func (c *inference) endpointFor(req *http.Request) (inferenceEndpoint, error) {
	if req.Method != http.MethodPost || req.Body == nil {
		return inferenceEndpoint{}, failure("api.invalid_input", nil)
	}
	if c.options.SigningAlgo.isMLDSA() && (req.URL.RawQuery != "" || req.URL.ForceQuery) {
		return inferenceEndpoint{}, invalidOption("request.url", "invalid_url")
	}
	target := *req.URL
	target.RawQuery = ""
	target.ForceQuery = false
	path, ok := strings.CutPrefix(target.String(), c.BaseURL())
	if ok {
		for _, endpoint := range inferenceEndpoints {
			if endpoint.path == path && (!endpoint.pqOnly || c.options.SigningAlgo.isMLDSA()) {
				return endpoint, nil
			}
		}
	}
	return inferenceEndpoint{}, failure("api.invalid_input", nil)
}
