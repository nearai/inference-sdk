package nearai

import (
	"bytes"
	"context"
	"io"
	"net/http"
)

// Each retry prepares a fresh wire request from the same serialized input.
type inferenceRequest struct {
	original         *http.Request
	endpoint         inferenceEndpoint
	model            string
	body             []byte
	generation       uint64
	validateDecision func([]byte) error
}

func (c *inference) parseRequest(req *http.Request) (*inferenceRequest, error) {
	ctx := req.Context()
	if body := req.Body; body != nil {
		// Closing the body interrupts a blocked upload before any preflight.
		stop := context.AfterFunc(ctx, func() { body.Close() })
		defer func() {
			if stop() {
				body.Close()
			}
		}()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	endpoint, err := c.endpointFor(req)
	if err != nil {
		return nil, err
	}
	generation := c.responseCacheGeneration()
	body, err := io.ReadAll(req.Body)
	if cancelled := ctx.Err(); cancelled != nil {
		return nil, cancelled
	}
	if err != nil {
		return nil, err
	}
	input := &inferenceRequest{original: req, endpoint: endpoint, body: body, generation: generation}
	if endpoint == systemOneEndpoint {
		input.model, input.body, err = parseSystemOneRequest(c.requestHeaders(req.Header), body)
		return input, err
	}
	parsed, err := decodeInferenceRequest(body)
	if err != nil {
		return nil, err
	}
	input.model, _ = parsed["model"].(string)
	if value, present := parsed["stream"]; present && c.options.SigningAlgo.isMLDSA() {
		_, valid := value.(bool)
		if endpoint.headerReceipt {
			// Plain JSON routes only reject streaming. Encrypted JSON omits the field entirely.
			valid = !c.options.E2EE && value != true
		}
		if !valid {
			return nil, invalidOption("stream", "unsupported_value")
		}
	}
	if endpoint == embeddingsEndpoint {
		return input, validateEmbeddingRequest(parsed, c.options)
	}
	return input, nil
}

func (r *inferenceRequest) validate(o InferenceOptions) error {
	if r.model == "" {
		return detail("api.invalid_input", "field", "model")
	}
	switch r.endpoint {
	case responsesEndpoint, messagesEndpoint, textEndpoint:
		if o.E2EE {
			return detail("api.invalid_input", "field", "E2EE")
		}
	case systemOneEndpoint:
		if o.SigningAlgo.isMLDSA() {
			return invalidDecisionInput("System One requires a classical signing algorithm")
		}
		if o.E2EE || o.OHTTP {
			return invalidDecisionInput("System One requires E2EE and OHTTP disabled")
		}
	}
	return nil
}

type exchange struct {
	client     *inference
	input      *inferenceRequest
	session    *session
	transport  http.RoundTripper
	modelKey   *ModelKey
	wire       *http.Request
	body       []byte
	encryption *PreparedE2EERequest
}

func (c *inference) prepare(input *inferenceRequest) (*exchange, error) {
	x := &exchange{client: c, input: input, body: input.body}
	var key *ModelKey
	if call := c.standalone; call != nil {
		x.transport, key = c.api.transport(), call.key
	} else {
		s, err := c.sessionForRequest(input.original.Context(), input.model, input.endpoint)
		if err != nil {
			return nil, err
		}
		x.session, x.transport, key = s, s.transport, s.modelKey()
	}
	if input.endpoint.pinModelKey {
		x.modelKey = key
	}
	req := input.original.Clone(input.original.Context())
	req.Host = ""
	req.Header = c.inferenceHeaders(input)
	req.Body = io.NopCloser(bytes.NewReader(input.body))
	req.ContentLength = int64(len(input.body))
	req.TransferEncoding = nil
	req.Trailer = nil
	req.GetBody = nil
	x.wire = req
	if !c.options.E2EE {
		if x.modelKey != nil {
			req.Header.Set("X-Model-Pub-Key", x.modelKey.PublicKey)
		}
		return x, nil
	}
	if x.modelKey == nil {
		return nil, failure("policy.model_attestation_required", nil)
	}
	var err error
	if input.endpoint.headerReceipt {
		x.encryption, err = PrepareE2EEV4Request(req, *x.modelKey, "/v1/"+input.endpoint.path)
	} else {
		x.encryption, err = PrepareE2EEChatRequestWithVersion(req, *x.modelKey, c.options.E2EEVersion, c.options.ModelKeyMode)
	}
	if err != nil {
		return nil, err
	}
	x.wire = x.encryption.Request
	x.wire.GetBody = nil
	x.body, err = io.ReadAll(x.wire.Body)
	if err != nil {
		return nil, err
	}
	x.wire.Body = io.NopCloser(bytes.NewReader(x.body))
	return x, nil
}
