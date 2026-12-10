package nearai

import (
	"context"
	"errors"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"syscall"
	"time"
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
	var n net.Error
	var dns *net.DNSError
	if (errors.As(err, &n) && n.Timeout()) || errors.As(err, &dns) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTUNREACH) {
		return transientSendError{err}
	}
	return err
}

const retryBackoff time.Duration = -1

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
	for _, name := range []string{"retry-after-ms", "retry-after"} {
		raw := r.Header.Get(name)
		if raw == "" {
			continue
		}
		value, err := strconv.ParseFloat(raw, 64)
		if err != nil && !errors.Is(err, strconv.ErrRange) {
			if name == "retry-after" {
				if when, err := http.ParseTime(raw); err == nil {
					d := max(0, time.Until(when))
					return d, d <= 2*time.Minute
				}
			}
			continue
		}
		if math.IsNaN(value) || value < 0 {
			continue
		}
		unit := time.Second
		if name == "retry-after-ms" {
			unit = time.Millisecond
		}
		if value > float64(2*time.Minute/unit) {
			return 0, false
		}
		return time.Duration(value * float64(unit)), true
	}
	return retryBackoff, true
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
			delay = time.Duration(math.Ldexp(float64(500*time.Millisecond), min(attempt, 4)) * (1 - 0.25*rand.Float64()))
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
