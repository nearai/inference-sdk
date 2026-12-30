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
	"strings"
	"syscall"
	"time"
)

type retryCountKey struct{}

// WithMaxRetries sets the number of extra attempts for an inference request
// or standalone Cloud API fetch. It overrides the client default.
func WithMaxRetries(ctx context.Context, count int) context.Context {
	return context.WithValue(ctx, retryCountKey{}, count)
}

type transientSendError struct {
	error
	delay time.Duration
}

func (e transientSendError) Unwrap() error { return e.error }

func classifySendError(err error) error {
	var wait retryWait
	if errors.As(err, &wait) {
		return transientSendError{err, time.Duration(wait)}
	}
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
		return transientSendError{err, retryBackoff}
	}
	return err
}

const (
	retryBackoff  time.Duration = -1
	maxRetryDelay               = 2 * time.Minute
)

type retryWait time.Duration

func (retryWait) Error() string { return "retryable HTTP response" }
func retryStatusCause(r *http.Response) error {
	if delay, ok := (retryPolicy{}).delay(r); ok {
		return retryWait(delay)
	}
	return nil
}

// Cloud and inference requests share the provider's retry hints. Verification
// services have a narrower status policy and their own time budget.
type retryPolicy struct {
	resource       string
	pqModelReceipt bool
	verification   bool
	rateLimitDelay time.Duration
	stopIfCached   func() bool
}

func (p retryPolicy) retryable(r *http.Response) bool {
	status := r.StatusCode
	hint := r.Header.Get("x-should-retry")
	if status < 300 || hint == "false" {
		return false
	}
	if status == 408 || status == 429 || (status >= 500 && status < 600) {
		return true
	}
	if p.verification {
		return false
	}
	return hint == "true" || status == 409 || (p.resource != "" && status == 425) ||
		(p.resource == "completion_signature" && status == 404)
}

// The receipt can remain available for a later manual lookup even when
// the status does not permit automatic polling.
func (p retryPolicy) shouldRetry(r *http.Response) bool {
	return p.retryable(r) && (!p.pqModelReceipt || transientReceiptStatus(r.StatusCode))
}

func (p retryPolicy) delay(r *http.Response) (time.Duration, bool) {
	if !p.shouldRetry(r) {
		return 0, false
	}
	return p.responseDelay(r)
}

func (p retryPolicy) responseDelay(r *http.Response) (time.Duration, bool) {
	for _, name := range []string{"retry-after-ms", "retry-after"} {
		raw := strings.TrimSpace(r.Header.Get(name))
		if raw == "" {
			continue
		}
		value, err := strconv.ParseFloat(raw, 64)
		if err != nil && !errors.Is(err, strconv.ErrRange) {
			if name == "retry-after" {
				if when, err := http.ParseTime(raw); err == nil {
					d := max(0, time.Until(when))
					return d, p.verification || d <= maxRetryDelay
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
		if value >= float64(math.MaxInt64)/float64(unit) || (!p.verification && value > float64(maxRetryDelay/unit)) {
			return 0, false
		}
		return time.Duration(value * float64(unit)), true
	}
	if r.StatusCode == http.StatusTooManyRequests && p.rateLimitDelay > 0 {
		return p.rateLimitDelay, true
	}
	return retryBackoff, true
}

func requestRetries(ctx context.Context, fallback int) int {
	if count, ok := ctx.Value(retryCountKey{}).(int); ok {
		return count
	}
	return fallback
}

func (c *inference) retryCount(ctx context.Context) int {
	return requestRetries(ctx, c.options.MaxRetries)
}

func (c *inference) retryInference(ctx context.Context, send func() (*http.Response, error)) (*http.Response, error) {
	return retryPolicy{}.do(ctx, c.ctx, c.retryCount(ctx), send)
}

func (p retryPolicy) do(ctx, client context.Context, count int, send func() (*http.Response, error)) (*http.Response, error) {
	if count < 0 {
		return nil, detail("api.invalid_input", "field", "MaxRetries")
	}
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if client.Err() != nil {
			return nil, failure("api.client_closed", nil)
		}
		response, err := send()
		var delay time.Duration
		var again bool
		var transient transientSendError
		if errors.As(err, &transient) {
			err, again, delay = transient.error, true, transient.delay
		} else if err == nil && response != nil {
			delay, again = p.delay(response)
		}
		if !again || attempt >= count {
			return response, err
		}
		if p.pqModelReceipt && delay == retryBackoff {
			delay = time.Duration(attempt+1) * 50 * time.Millisecond
		}
		if delay == retryBackoff {
			delay = time.Duration(math.Ldexp(float64(500*time.Millisecond), min(attempt, 4)) * (1 - 0.25*rand.Float64()))
		}
		if deadline, ok := ctx.Deadline(); p.verification && ok && delay >= time.Until(deadline) {
			return response, err
		}
		if response != nil {
			response.Body.Close()
		}
		if err := waitForRetry(ctx, client, delay); err != nil {
			return nil, err
		}
	}
}

func waitForRetry(ctx, client context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-client.Done():
		return failure("api.client_closed", nil)
	case <-timer.C:
		return nil
	}
}

// Include interrupted success bodies in the retry budget. Parsing and
// verification happen after this function returns, on the final attempt only.
func (p retryPolicy) buffered(client *http.Client, req *http.Request, maxRetries int, limit int64) (*http.Response, []byte, error) {
	ctx := req.Context()
	var data []byte
	retry := false
	res, err := p.do(ctx, context.Background(), maxRetries, func() (*http.Response, error) {
		data = nil
		if retry && p.stopIfCached != nil && p.stopIfCached() {
			// The caller already has a verified entry. No request was made.
			return nil, nil
		}
		r := req.Clone(ctx)
		if retry && req.Body != nil && req.Body != http.NoBody {
			if req.GetBody == nil {
				return nil, failure("api.invalid_input", nil)
			}
			var err error
			r.Body, err = req.GetBody()
			if err != nil {
				return nil, err
			}
		}
		retry = true
		response, err := client.Do(r)
		if err != nil {
			return nil, classifySendError(err)
		}
		if response.StatusCode >= 200 && response.StatusCode < 300 {
			data, err = readResponseBounded(response, limit)
			var sdk *Error
			if p.pqModelReceipt && !errors.As(err, &sdk) && (err != nil || unavailableReceipt(data)) {
				err = failure("api.completion_signature_unavailable", err)
				if delay, ok := p.responseDelay(response); ok && response.Header.Get("X-Should-Retry") != "false" {
					err = transientSendError{err, delay}
				}
			}
		}
		response.Body.Close()
		response.Body = http.NoBody
		return response, classifySendError(err)
	})
	return res, data, err
}
