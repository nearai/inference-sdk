package nearai

import (
	"net/http"
	"strings"
)

type inferenceEndpoint struct {
	path     string
	pqOnly   bool
	jsonOnly bool
}

var (
	chatEndpoint       = inferenceEndpoint{path: "chat/completions"}
	embeddingsEndpoint = inferenceEndpoint{path: "embeddings", jsonOnly: true}
	textEndpoint       = inferenceEndpoint{path: "completions", pqOnly: true}
	imagesEndpoint     = inferenceEndpoint{path: "images/generations", pqOnly: true, jsonOnly: true}
	responsesEndpoint  = inferenceEndpoint{path: "responses"}
	messagesEndpoint   = inferenceEndpoint{path: "messages"}
	systemOneEndpoint  = inferenceEndpoint{path: "systemone"}

	inferenceEndpoints = [...]inferenceEndpoint{
		chatEndpoint, embeddingsEndpoint, responsesEndpoint, messagesEndpoint, systemOneEndpoint,
		textEndpoint, imagesEndpoint,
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

type receiptIDSource uint8

const (
	bodyID receiptIDSource = iota
	optionalBodyID
	inferenceHeaderID
)

// Routing and receipt signing are independent. Responses can pin a model
// for routing and still require a Gateway signature.
type inferencePlan struct {
	pinModelKey          bool
	requireGatewaySigner bool
	receiptID            receiptIDSource
}

func planInference(endpoint inferenceEndpoint, o InferenceOptions) (inferencePlan, error) {
	pq := o.SigningAlgo.isMLDSA()
	switch endpoint {
	case responsesEndpoint, messagesEndpoint, textEndpoint:
		if o.E2EE {
			return inferencePlan{}, detail("api.invalid_input", "field", "E2EE")
		}
		return inferencePlan{pinModelKey: endpoint == responsesEndpoint && !pq, requireGatewaySigner: true}, nil
	case systemOneEndpoint:
		if pq {
			return inferencePlan{}, invalidDecisionInput("System One requires a classical signing algorithm")
		}
		if o.E2EE || o.OHTTP {
			return inferencePlan{}, invalidDecisionInput("System One requires E2EE and OHTTP disabled")
		}
		return inferencePlan{pinModelKey: true}, nil
	case embeddingsEndpoint:
		if o.E2EE && (o.E2EEVersion == E2EEVersion3 || !pq && o.ModelKeyMode != "") {
			return inferencePlan{}, detail("api.invalid_input", "resource", "embeddings")
		}
		if !pq {
			return inferencePlan{pinModelKey: true, receiptID: optionalBodyID}, nil
		}
	}
	if pq && !o.E2EE {
		plan := inferencePlan{requireGatewaySigner: true}
		if endpoint.jsonOnly {
			plan.receiptID = inferenceHeaderID
		}
		return plan, nil
	}
	return inferencePlan{pinModelKey: true, receiptID: bodyID}, nil
}
