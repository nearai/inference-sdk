package nearai

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
)

type inference struct {
	options      InferenceOptions
	startRequest func() selectTarget
	api          *cloudAPI
	ctx          context.Context
}

// HTTPClient returns an adapter that can be supplied to openai-go WithHTTPClient.
func (c *inference) HTTPClient() *http.Client {
	return &http.Client{Transport: c, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (c *inference) BaseURL() string { return c.api.base.String() }

// RoundTrip supplies the verified transport to native and external HTTP clients.
func (c *inference) RoundTrip(req *http.Request) (*http.Response, error) {
	input, err := c.parseRequest(req, c.startRequest())
	if err != nil {
		return nil, err
	}
	return c.execute(input, c.retryInference)
}

type sendPolicy func(context.Context, func() (*http.Response, error)) (*http.Response, error)

func (c *inference) execute(input *inferenceRequest, retry sendPolicy) (*http.Response, error) {
	if input.model == "" {
		return nil, detail("api.invalid_input", "field", "model")
	}
	plan, err := planInference(input.endpoint, c.options)
	if err != nil {
		return nil, err
	}
	input.plan = plan
	// Prepare each attempt from scratch. Only the final response reaches receipt capture.
	ctx := input.original.Context()
	var attempt *exchange
	res, err := retry(ctx, func() (*http.Response, error) {
		var err error
		attempt, err = c.prepare(input)
		if err != nil {
			return nil, err
		}
		return attempt.send()
	})
	if err != nil {
		return nil, err
	}
	return attempt.receive(res)
}

func (x *exchange) send() (*http.Response, error) {
	ctx, release := withClientLifetime(x.wire.Context(), x.client.ctx)
	response, err := x.roundTrip(x.wire.WithContext(ctx))
	if err != nil {
		release()
		if x.input.endpoint == systemOneEndpoint {
			return nil, decisionTransportError("request", err)
		}
		return nil, classifySendError(err)
	}
	response.Body = &cancelBody{ReadCloser: response.Body, cancel: release}
	if x.retireKey != nil || x.client.options.SigningAlgo.isMLDSA() && x.client.options.ModelKeyMode == "ephemeral" {
		return x.checkRejectedKey(response)
	}
	return response, nil
}

func (x *exchange) receive(res *http.Response) (*http.Response, error) {
	if x.input.endpoint == systemOneEndpoint {
		return x.receiveDecision(res)
	}
	if err := decodeResponse(res); err != nil {
		res.Body.Close()
		return nil, err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return res, nil
	}
	if x.encryption != nil && x.encryption.pq != nil {
		res.Body = http.MaxBytesReader(nil, res.Body, 64<<20)
	}
	if x.input.endpoint.jsonOnly {
		media := mediaTypeEssence(res.Header.Get("Content-Type"))
		if media != "application/json" {
			res.Body.Close()
			return nil, detail("api.invalid_response", "path", x.input.endpoint.path)
		}
		return x.receiveJSON(res)
	}
	return x.captureCompletion(res)
}

func (x *exchange) checkRejectedKey(res *http.Response) (*http.Response, error) {
	switch res.StatusCode {
	case http.StatusConflict, http.StatusTooManyRequests, http.StatusServiceUnavailable:
		// A refusal can change the key used by the very next attempt.
		if err := decodeResponse(res); err != nil {
			res.Body.Close()
			return nil, err
		}
		// Inspect only bounded, complete PQ refusal bodies.
		if x.client.options.SigningAlgo.isMLDSA() {
			res.Body = http.MaxBytesReader(nil, res.Body, 64<<10)
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				return nil, failure("api.body_too_large", err)
			}
			// The status still controls retries. Only a complete refusal can rotate the key.
			if delay, ok := (retryPolicy{}).delay(res); ok {
				return nil, transientSendError{err, delay}
			}
			return nil, err
		}
		code := keyRejectionCode(body)
		rejected := res.StatusCode == http.StatusConflict && code == staleModelKeyCode ||
			res.StatusCode != http.StatusConflict && code == "ephemeral_replica_unavailable"
		if rejected && x.retireKey != nil {
			x.retireKey()
		}
		if rejected && x.client.options.SigningAlgo.isMLDSA() {
			// Retire a rejected PQ key for the next call without replaying this one.
			if res.Header == nil {
				res.Header = make(http.Header)
			}
			res.Header.Set("X-Should-Retry", "false")
		}
		res.Body = io.NopCloser(bytes.NewReader(body))
	}
	return res, nil
}

const staleModelKeyCode = "stale_model_key"

func keyRejectionCode(body []byte) string {
	parsed, err := decodeObject(bytes.TrimPrefix(body, []byte("\ufeff")))
	if err != nil {
		return ""
	}
	rejection, _ := parsed["error"].(map[string]any)
	code, _ := rejection["code"].(string)
	return code
}

func isStaleModelKey(body []byte) bool { return keyRejectionCode(body) == staleModelKeyCode }

type cancelBody struct {
	io.ReadCloser
	cancel func()
	once   sync.Once
}

func (b *cancelBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.cancel)
	return err
}
