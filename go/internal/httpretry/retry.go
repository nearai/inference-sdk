// Package httpretry shares transport retry decisions across SDK requests.
package httpretry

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

const VerificationTimeout = 30 * time.Second
const Backoff time.Duration = -1

func Transient(err error) bool {
	var n net.Error
	var dns *net.DNSError
	return (errors.As(err, &n) && n.Timeout()) || errors.As(err, &dns) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTUNREACH)
}

func RetryAfter(r *http.Response) (time.Duration, bool) {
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
	return Backoff, true
}

func Delay(attempt int) time.Duration {
	return time.Duration(math.Ldexp(float64(500*time.Millisecond), min(attempt, 4)) * (1 - 0.25*rand.Float64()))
}

// Verification replays a single lookup. The caller owns the deadline and
// supplies a fresh request body on each attempt.
func Verification(ctx context.Context, send func() (*http.Response, error)) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		res, err := send()
		if attempt == 2 {
			return res, err
		}
		delay := Backoff
		if err != nil {
			if !Transient(err) {
				return res, err
			}
		} else {
			status := res.StatusCode
			if status != 408 && status != 429 && (status < 500 || status >= 600) {
				return res, nil
			}
			var ok bool
			delay, ok = RetryAfter(res)
			if !ok {
				return res, nil
			}
		}
		if delay == Backoff {
			delay = Delay(attempt)
		}
		if deadline, ok := ctx.Deadline(); ok && delay >= time.Until(deadline) {
			return res, err
		}
		if res != nil {
			res.Body.Close()
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
	}
}
