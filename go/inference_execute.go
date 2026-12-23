package nearai

import (
	"bytes"
	"io"
	"net/http"
	"sync"
)

// RoundTrip supplies the verified transport to native and external HTTP clients.
func (c *inference) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		defer req.Body.Close()
	}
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
	res, err := c.retryInference(input.original.Context(), func() (*http.Response, error) {
		return c.sendAttempt(input)
	})
	if err == nil && input.endpoint == systemOneEndpoint && (res.StatusCode < 200 || res.StatusCode >= 300) {
		res.Body.Close()
		return nil, decisionStatusError(res.StatusCode)
	}
	return res, err
}

func (c *inference) sendAttempt(input *inferenceRequest) (*http.Response, error) {
	s, err := c.getSession(input.original.Context(), input.model)
	if err != nil {
		return nil, err
	}
	exchange, err := c.prepare(input, s)
	if err != nil {
		return nil, err
	}
	res, err := c.dispatch(exchange)
	if err != nil {
		return nil, err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		if c.options.ModelKeyMode == "ephemeral" {
			return c.checkRejectedKey(input.model, s, res)
		}
		return res, nil
	}
	return exchange.receive(res)
}

func (c *inference) dispatch(x *exchange) (*http.Response, error) {
	ctx, release := withClientLifetime(x.wire.Context(), c.ctx)
	response, err := x.session.transport.RoundTrip(x.wire.WithContext(ctx))
	if err != nil {
		release()
		if x.input.endpoint == systemOneEndpoint {
			return nil, decisionTransportError("request", err)
		}
		return nil, classifySendError(err)
	}
	response.Body = &cancelBody{ReadCloser: response.Body, cancel: release}
	if err = decodeResponse(response); err != nil {
		response.Body.Close()
		if x.input.endpoint == systemOneEndpoint {
			return nil, decisionTransportError("response_body", err)
		}
		return nil, err
	}
	return response, nil
}

func (c *inference) checkRejectedKey(model string, s *session, res *http.Response) (*http.Response, error) {
	switch res.StatusCode {
	case http.StatusConflict, http.StatusTooManyRequests, http.StatusServiceUnavailable:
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
