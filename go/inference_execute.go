package nearai

import (
	"bytes"
	"io"
	"net/http"
	"sync"
)

// RoundTrip supplies the verified transport to native and external HTTP clients.
func (c *inference) RoundTrip(req *http.Request) (*http.Response, error) {
	input, err := c.parseRequest(req)
	if err != nil {
		return nil, err
	}
	res, err := c.execute(input)
	if !c.standalone {
		return res, err
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	// Official stream types own the body until they finish reading or are closed.
	res.Body = &cancelBody{ReadCloser: res.Body, cancel: func() { c.Close() }}
	return res, nil
}

func (c *inference) execute(input *inferenceRequest) (*http.Response, error) {
	if err := input.validate(c.options); err != nil {
		return nil, err
	}
	// Authorize and prepare each attempt. Only the final response reaches receipt capture.
	ctx := input.original.Context()
	var attempt *exchange
	res, err := c.retryInference(ctx, func() (*http.Response, error) {
		session, err := c.sessionForRequest(ctx, input.model)
		if err != nil {
			return nil, err
		}
		attempt, err = c.prepare(input, session)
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
	response, err := x.session.transport.RoundTrip(x.wire.WithContext(ctx))
	if err != nil {
		release()
		if x.input.endpoint == systemOneEndpoint {
			return nil, decisionTransportError("request", err)
		}
		return nil, classifySendError(err)
	}
	response.Body = &cancelBody{ReadCloser: response.Body, cancel: release}
	if x.client.options.ModelKeyMode == "ephemeral" {
		return x.client.checkRejectedKey(x.input.model, x.session, response)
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
	if x.input.endpoint == embeddingsEndpoint {
		return x.receiveEmbeddings(res)
	}
	return x.captureCompletion(res)
}

func (c *inference) checkRejectedKey(model string, s *session, res *http.Response) (*http.Response, error) {
	switch res.StatusCode {
	case http.StatusConflict, http.StatusTooManyRequests, http.StatusServiceUnavailable:
		// A refusal can change the key used by the very next attempt.
		if err := decodeResponse(res); err != nil {
			res.Body.Close()
			return nil, err
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil {
			// The status still controls retries. Only a complete refusal can rotate the key.
			if delay, ok := (retryPolicy{}).delay(res); ok {
				return nil, transientSendError{err, delay}
			}
			return nil, err
		}
		switch keyRejectionCode(body) {
		case staleModelKeyCode, "ephemeral_replica_unavailable":
			c.rejectKey(model, s)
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
