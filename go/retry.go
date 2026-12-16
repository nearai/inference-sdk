package nearai

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/nearai/inference-sdk/go/internal/httpretry"
)

type retryCountKey struct{}

// WithMaxRetries overrides the client's extra inference attempts for calls using ctx.
func WithMaxRetries(ctx context.Context, count int) context.Context {
	return context.WithValue(ctx, retryCountKey{}, count)
}

type transientSendError struct{ error }

func (e transientSendError) Unwrap() error { return e.error }

func classifySendError(err error) error {
	var sdk *Error
	if err == nil || errors.As(err, &sdk) {
		return err
	}
	if httpretry.Transient(err) {
		return transientSendError{err}
	}
	return err
}

const retryBackoff = httpretry.Backoff

type retryWait time.Duration

func (retryWait) Error() string { return "retryable HTTP response" }
func retryStatusCause(r *http.Response) error {
	if delay, ok := responseRetryDelay(r); ok {
		return retryWait(delay)
	}
	return nil
}

func responseRetryDelay(r *http.Response) (time.Duration, bool) {
	status := r.StatusCode
	if status < 300 {
		return 0, false
	}
	hint := r.Header.Get("x-should-retry")
	if hint == "false" || (hint != "true" && status != 408 && status != 409 && status != 429 && (status < 500 || status >= 600)) {
		return 0, false
	}
	return httpretry.RetryAfter(r)
}

func (c *inferenceClient) retryCount(ctx context.Context) int {
	if count, ok := ctx.Value(retryCountKey{}).(int); ok {
		return count
	}
	return c.options.MaxRetries
}

func (c *inferenceClient) retryInference(ctx context.Context, send func() (*http.Response, error)) (*http.Response, error) {
	count := c.retryCount(ctx)
	if count < 0 {
		return nil, detail("api.invalid_input", "field", "MaxRetries")
	}
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if c.ctx.Err() != nil {
			return nil, failure("api.client_closed", nil)
		}
		response, err := send()
		var delay time.Duration
		var again bool
		var transient transientSendError
		if errors.As(err, &transient) {
			err, again, delay = transient.error, true, retryBackoff
		} else if err != nil {
			var wait retryWait
			again = errors.As(err, &wait)
			delay = time.Duration(wait)
		} else if response != nil {
			delay, again = responseRetryDelay(response)
		}
		if !again || attempt >= count {
			return response, err
		}
		if response != nil {
			response.Body.Close()
		}
		if delay == retryBackoff {
			delay = httpretry.Delay(attempt)
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-c.ctx.Done():
			timer.Stop()
			return nil, failure("api.client_closed", nil)
		case <-timer.C:
		}
	}
}
