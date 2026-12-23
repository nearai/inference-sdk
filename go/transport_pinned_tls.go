package nearai

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net/http"
	"net/url"
	"time"
)

// NewPinnedTransport clones a standard HTTP transport and enforces the quote-
// authenticated SPKI pin during TLS handshake, before request bytes are sent.
func NewPinnedTransport(base *http.Transport, fingerprint string) (*http.Transport, error) {
	expected, e := hexSize(fingerprint, 32)
	if e != nil {
		return nil, e
	}
	if base == nil {
		base, _ = http.DefaultTransport.(*http.Transport)
		if base == nil {
			return nil, detail("api.invalid_input", "reason", "TLS pinning requires *http.Transport")
		}
	}
	if base.DialTLSContext != nil || base.DialTLS != nil {
		return nil, failure("api.invalid_input", nil)
	}
	t := base.Clone()
	// Transport selects the proxy for each request before dialing or reusing a connection.
	proxy := t.Proxy
	t.Proxy = func(req *http.Request) (*url.URL, error) {
		if req.URL.Scheme != "https" {
			return nil, detail("api.invalid_input", "expected", "HTTPS for pinned TLS")
		}
		if proxy == nil {
			return nil, nil
		}
		return proxy(req)
	}
	if t.IdleConnTimeout == 0 {
		t.IdleConnTimeout = 90 * time.Second
	}
	if t.TLSClientConfig == nil {
		t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		t.TLSClientConfig = t.TLSClientConfig.Clone()
	}
	if t.TLSClientConfig.InsecureSkipVerify {
		return nil, failure("api.invalid_input", nil)
	}
	previous := t.TLSClientConfig.VerifyConnection
	t.TLSClientConfig.VerifyConnection = func(s tls.ConnectionState) error {
		if previous != nil {
			if e := previous(s); e != nil {
				return e
			}
		}
		if len(s.PeerCertificates) == 0 {
			return failure("binding.spki_fingerprint_required", nil)
		}
		sum := sha256.Sum256(s.PeerCertificates[0].RawSubjectPublicKeyInfo)
		if hex.EncodeToString(sum[:]) != hex.EncodeToString(expected) {
			return failure("binding.spki_fingerprint_mismatch", nil)
		}
		return nil
	}
	return t, nil
}
