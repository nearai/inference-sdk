package nearai

import (
	"net/http"
	"strings"
)

func (c *inference) requestHeaders(overrides http.Header) http.Header {
	h := c.api.headers.Clone()
	for k, v := range overrides {
		h[http.CanonicalHeaderKey(k)] = v
	}
	return h
}

func (c *inference) inferenceHeaders(input *inferenceRequest) http.Header {
	h := c.requestHeaders(input.original.Header)
	// The verified connection owns credentials, even when a provider SDK supplies its own.
	h.Del("Authorization")
	if auth := c.api.headers.Get("Authorization"); auth != "" {
		h.Set("Authorization", auth)
	}
	if c.options.APIKey != "" {
		h.Del("Api-Key")
	}
	if input.endpoint == systemOneEndpoint {
		h.Del("Api-Key")
		for _, value := range c.api.headers.Values("Api-Key") {
			h.Add("Api-Key", value)
		}
		h.Set("Accept", "application/json")
	}
	removeE2EEHeaders(h)
	if c.options.SigningAlgo.isMLDSA() {
		h.Set("X-Signing-Algo", string(c.options.SigningAlgo))
	}
	if input.endpoint == messagesEndpoint {
		h.Del("X-Api-Key")
		if key := c.api.headers.Get("X-Api-Key"); key != "" {
			h.Set("X-Api-Key", key)
		}
		if h.Get("Anthropic-Version") == "" {
			h.Set("Anthropic-Version", "2023-06-01")
		}
	}
	removeBodyHeaders(h)
	h.Set("Accept-Encoding", "identity")
	h.Set("Content-Type", "application/json")
	h.Set(NoAliasingHeader, "true")
	return h
}

func mediaTypeEssence(contentType string) string {
	if idx := strings.IndexByte(contentType, ';'); idx >= 0 {
		contentType = contentType[:idx]
	}
	return strings.TrimSpace(strings.ToLower(contentType))
}

func removeE2EEHeaders(h http.Header) {
	for _, name := range []string{"X-Signing-Algo", "X-Client-Pub-Key", "X-Model-Pub-Key", "X-Encryption-Version", "X-Encrypt-All-Fields", "X-Key-Mode"} {
		h.Del(name)
	}
}

func removeBodyHeaders(h http.Header) {
	for _, name := range []string{
		"Content-Length",
		"Transfer-Encoding",
		"Trailer",
		"Content-MD5",
		"Digest",
		"Content-Digest",
		"Repr-Digest",
		"Content-Encoding",
		"ETag",
		"Last-Modified",
	} {
		h.Del(name)
	}
}
