package nearai

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/andybalholm/brotli"
	"golang.org/x/net/http/httpguts"
)

const DefaultBaseURL = "https://cloud-api.near.ai/v1"

const NoAliasingHeader = "X-No-Aliasing"

// ClientOptions configures the Cloud API. HTTPClient is borrowed, never closed.
// A custom transport is part of the trust boundary and must perform normal TLS verification.
type ClientOptions struct {
	// API Key is optional. Gateway reports omit authentication;
	// model reports through the Gateway use it for organization access.
	APIKey     string
	BaseURL    string
	Headers    http.Header
	HTTPClient *http.Client
}

const (
	defaultRequestTimeout = 2 * time.Minute
	pqSignatureRetries    = 2
)

// cloudAPI holds an immutable connection configuration. Verified sessions
// replace the transport on a copy.
type cloudAPI struct {
	base       *url.URL
	headers    http.Header
	http       *http.Client
	maxRetries int
}

func (c *cloudAPI) transport() http.RoundTripper {
	if c.http.Transport == nil {
		return http.DefaultTransport
	}
	return c.http.Transport
}

func cloudBaseURL(raw string) (*url.URL, error) {
	if raw == "" {
		raw = DefaultBaseURL
	}
	invalid := func() error {
		err := invalidOption("BaseURL", "invalid_url")
		err.Details["expected"] = "an absolute HTTP(S) URL without a query or fragment"
		return err
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, invalid()
	}
	if u.User != nil || strings.ContainsAny(raw, "?#") {
		return nil, invalid()
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return nil, invalid()
		}
	}
	escaped := strings.TrimRight(u.EscapedPath(), "/") + "/"
	u.Path, _ = url.PathUnescape(escaped)
	u.RawPath = escaped
	return u, nil
}

func newCloudAPI(o ClientOptions) (*cloudAPI, error) {
	u, err := cloudBaseURL(o.BaseURL)
	if err != nil {
		return nil, err
	}
	if err := validateHeaders(o.Headers); err != nil {
		return nil, err
	}
	h := make(http.Header)
	for k, v := range o.Headers {
		name := http.CanonicalHeaderKey(k)
		h[name] = append(h[name], v...)
	}

	if o.APIKey != "" {
		if !httpguts.ValidHeaderFieldValue(o.APIKey) {
			return nil, detail("api.invalid_input", "field", "apiKey")
		}
		h.Set("Authorization", "Bearer "+o.APIKey)
		h.Del("Api-Key")
	}
	client := &http.Client{Timeout: defaultRequestTimeout}
	if o.HTTPClient != nil {
		*client = *o.HTTPClient
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &cloudAPI{base: u, headers: h, http: client}, nil
}

func validateHeaders(headers http.Header) error {
	for k, v := range headers {
		if !httpguts.ValidHeaderFieldName(k) {
			return detail("api.invalid_input", "field", "headers")
		}
		for _, value := range v {
			if !httpguts.ValidHeaderFieldValue(value) {
				return detail("api.invalid_input", "field", "headers")
			}
		}
	}
	return nil
}

func (c *cloudAPI) endpoint(path string, q url.Values) string {
	u := *c.base
	unescaped, _ := url.PathUnescape(path)
	u.Path += unescaped
	u.RawPath = c.base.EscapedPath() + path
	u.RawQuery = q.Encode()
	return u.String()
}

func decodeObject(b []byte) (map[string]any, error) {
	var v map[string]any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if e := d.Decode(&v); e != nil || v == nil || !json.Valid(b) || !utf8.Valid(b) {
		return nil, failure("api.invalid_response", e)
	}
	return v, nil
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	readLimit := limit
	if limit < math.MaxInt64 {
		readLimit++
	}
	b, e := io.ReadAll(io.LimitReader(r, readLimit))
	if e == nil && int64(len(b)) > limit {
		return nil, failure("api.body_too_large", nil)
	}
	return b, e
}

// Decode before capturing signed bytes or applying response size limits.
func decodeResponse(res *http.Response) error {
	var reader io.Reader
	switch strings.ToLower(strings.TrimSpace(res.Header.Get("Content-Encoding"))) {
	case "gzip":
		var err error
		reader, err = gzip.NewReader(res.Body)
		if err != nil {
			return err
		}
	case "br":
		reader = brotli.NewReader(res.Body)
	default:
		return nil
	}
	res.Body = struct {
		io.Reader
		io.Closer
	}{reader, res.Body}
	res.Header.Del("Content-Encoding")
	res.Header.Del("Content-Length")
	res.ContentLength = -1
	res.Uncompressed = true
	return nil
}

func readResponseBounded(res *http.Response, limit int64) ([]byte, error) {
	if err := decodeResponse(res); err != nil {
		return nil, err
	}
	return readBounded(res.Body, limit)
}

func (c *cloudAPI) get(ctx context.Context, resource, path string, q url.Values) ([]byte, string, error) {
	return c.getWithPolicy(ctx, retryPolicy{resource: resource}, path, q)
}

func (c *cloudAPI) getWithPolicy(ctx context.Context, policy retryPolicy, path string, q url.Values) ([]byte, string, error) {
	resource := policy.resource
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint(path, q), nil)
	if err != nil {
		return nil, "", failure("api.invalid_input", err)
	}
	req.Header = c.headers.Clone()
	switch resource {
	case "gateway_attestation":
		for _, name := range []string{"Authorization", "Api-Key", "X-Api-Key"} {
			req.Header.Del(name)
		}
	case "model_attestation":
		req.Header.Set(NoAliasingHeader, "true")
	}
	retries, limit := requestRetries(ctx, c.maxRetries), int64(16<<20)
	if policy.pqModelReceipt {
		retries, limit = pqSignatureRetries, 8<<20
	}
	res, data, err := policy.buffered(c.http, req, retries, limit)
	if err != nil {
		var sdk *Error
		if errors.As(err, &sdk) {
			return nil, "", sdk
		}
		reason := "request"
		if res != nil {
			reason = "response_body"
		}
		return nil, "", &Error{Code: "api.transport_failed", Retryable: true, Cause: err,
			Details: map[string]any{"resource": resource, "reason": reason}}
	}
	if policy.pqModelReceipt && policy.shouldRetry(res) {
		return nil, "", failure("api.completion_signature_unavailable", nil)
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, "", &Error{
			Code: "api.http_status", Retryable: policy.retryable(res),
			Details: map[string]any{"resource": resource, "status": res.StatusCode},
		}
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(data) || !json.Valid(data) {
		return nil, "", detail("api.invalid_json", "resource", resource)
	}
	var peer string
	if resource == "gateway_attestation" && res.TLS != nil && len(res.TLS.PeerCertificates) > 0 {
		sum := sha256.Sum256(res.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
		peer = hex.EncodeToString(sum[:])
	}
	return data, peer, nil
}
