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
	plan             inferencePlan
	selectTarget     selectTarget
	validateDecision func([]byte) error
	resultID         *string
}

func (c *inference) parseRequest(req *http.Request, selectTarget selectTarget) (*inferenceRequest, error) {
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
	body, err := io.ReadAll(req.Body)
	if cancelled := ctx.Err(); cancelled != nil {
		return nil, cancelled
	}
	if err != nil {
		return nil, err
	}
	input := &inferenceRequest{original: req, endpoint: endpoint, body: body, selectTarget: selectTarget}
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
		if endpoint.jsonOnly {
			// Plain JSON routes only reject streaming. Encrypted JSON omits the field entirely.
			valid = !c.options.E2EE && value != true
		}
		if !valid {
			return nil, invalidOption("stream", "unsupported_value")
		}
	}
	if endpoint.jsonOnly && parsed["stream"] == true {
		return nil, detail("api.invalid_input", "field", "stream")
	}
	return input, nil
}

type recordResponse func(string, *responseRecord) error

type inferenceTarget struct {
	roundTrip    func(*http.Request) (*http.Response, error)
	modelKey     *ModelKey
	retireKey    func()
	binding      *receiptBinding
	record       recordResponse
	finishStream func(*responseRecord)
}

type selectTarget func(context.Context, string, inferencePlan) (inferenceTarget, error)

type exchange struct {
	client *inference
	input  *inferenceRequest
	inferenceTarget
	wire       *http.Request
	body       []byte
	encryption *PreparedE2EERequest
}

func (c *inference) prepare(input *inferenceRequest) (*exchange, error) {
	target, err := input.selectTarget(input.original.Context(), input.model, input.plan)
	if err != nil {
		return nil, err
	}
	x := &exchange{client: c, input: input, body: input.body, inferenceTarget: target}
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
	if input.endpoint.jsonOnly {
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
