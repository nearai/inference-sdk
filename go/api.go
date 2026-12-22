package nearai

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"time"

	"github.com/andybalholm/brotli"
)

// AttestationClient fetches evidence without making any claim that it is verified.
type AttestationClient struct {
	base    *url.URL
	headers http.Header
	http    *http.Client
	direct  bool
}

func NewAttestationClient(o ClientOptions) (*AttestationClient, error) { return newAPIClient(o, false) }

func newAPIClient(o ClientOptions, direct bool) (*AttestationClient, error) {
	if o.BaseURL == "" {
		if direct {
			return nil, failure("api.invalid_input", nil)
		}
		o.BaseURL = DefaultBaseURL
	}
	u, e := url.Parse(o.BaseURL)
	if e != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, failure("api.invalid_input", e)
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/"
	h := make(http.Header)
	for k, v := range o.Headers {
		h[http.CanonicalHeaderKey(k)] = append([]string(nil), v...)
	}
	if o.APIKey != "" {
		h.Set("Authorization", "Bearer "+o.APIKey)
		h.Del("Api-Key")
	}
	client := &http.Client{Timeout: 2 * time.Minute}
	if o.HTTPClient != nil {
		*client = *o.HTTPClient
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &AttestationClient{base: u, headers: h, http: client, direct: direct}, nil
}

func (c *AttestationClient) endpoint(path string, q url.Values) string {
	u := *c.base
	unescaped, _ := url.PathUnescape(path)
	u.Path += unescaped
	u.RawPath = c.base.EscapedPath() + path
	u.RawQuery = q.Encode()
	return u.String()
}

func nonce() string {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b)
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

func (c *AttestationClient) get(ctx context.Context, path string, q url.Values) ([]byte, string, error) {
	req, e := http.NewRequestWithContext(ctx, "GET", c.endpoint(path, q), nil)
	if e != nil {
		return nil, "", e
	}
	req.Header = c.headers.Clone()
	if path == "attestation/report" && (c.direct || !q.Has("model")) {
		for _, name := range []string{"Authorization", "Api-Key", "X-Api-Key"} {
			req.Header.Del(name)
		}
	}
	req.Header.Set(NoAliasingHeader, "true")
	res, e := c.http.Do(req)
	if e != nil {
		var sdk *Error
		if errors.As(e, &sdk) {
			return nil, "", sdk
		}
		return nil, "", &Error{Code: "api.transport_failed", Retryable: true, Cause: e}
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, "", &Error{
			Code:      "api.http_status",
			Details:   map[string]any{"status": res.StatusCode},
			Retryable: res.StatusCode == 408 || res.StatusCode == 425 || res.StatusCode == 429 || res.StatusCode >= 500,
		}
	}
	b, e := readResponseBounded(res, 16<<20)
	if e != nil {
		return nil, "", e
	}
	if !json.Valid(b) {
		return nil, "", failure("api.invalid_json", nil)
	}
	fp := ""
	if res.TLS != nil && len(res.TLS.PeerCertificates) > 0 {
		sum := sha256.Sum256(res.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
		fp = hex.EncodeToString(sum[:])
	}
	return b, fp, nil
}

func optionsQuery(o FetchOptions) (url.Values, error) {
	q := url.Values{}
	if o.SigningAlgo != "" {
		if o.SigningAlgo != Ed25519 && o.SigningAlgo != ECDSA && !o.SigningAlgo.isMLDSA() {
			return nil, failure("api.invalid_input", nil)
		}
		q.Set("signing_algo", string(o.SigningAlgo))
	}
	if o.SigningAddress != "" {
		if o.SigningAlgo == "" {
			address, e := unhex(o.SigningAddress)
			if e != nil || (len(address) != 20 && len(address) != 32) {
				return nil, failure("api.invalid_input", e)
			}
		} else if o.SigningAlgo.isMLDSA() {
			if _, err := hexSize(o.SigningAddress, 64); err != nil {
				return nil, failure("api.invalid_input", err)
			}
		} else if _, e := signingBytes(SigningIdentity{o.SigningAlgo, o.SigningAddress}); e != nil {
			return nil, e
		}
		q.Set("signing_address", o.SigningAddress)
	}
	return q, nil
}

// SupportsNearModelAttestation reports whether NEAR model attestation reports
// are expected for a catalog entry.
func SupportsNearModelAttestation(metadata ModelMetadata) bool {
	return metadata.ProviderType == "vllm" && metadata.AttestationSupported
}

func (c *AttestationClient) FetchModelMetadata(ctx context.Context, model string) (ModelMetadata, error) {
	var m ModelMetadata
	if model == "" {
		return m, failure("api.invalid_input", nil)
	}
	if model == "." || model == ".." {
		return m, failure("api.invalid_input", nil)
	}
	b, _, e := c.get(ctx, "model/"+url.PathEscape(model), nil)
	if e != nil {
		return m, e
	}
	var raw struct {
		Metadata struct {
			Provider  *string `json:"providerType"`
			Supported *bool   `json:"attestationSupported"`
		} `json:"metadata"`
	}
	if e = json.Unmarshal(b, &raw); e != nil || raw.Metadata.Provider == nil || raw.Metadata.Supported == nil {
		return m, failure("api.invalid_response", e)
	}
	m.ModelID = model
	m.ProviderType = *raw.Metadata.Provider
	m.AttestationSupported = *raw.Metadata.Supported
	return m, nil
}

func (c *AttestationClient) FetchGatewayAttestation(ctx context.Context, o FetchOptions) (FetchedGatewayAttestation, error) {
	var out FetchedGatewayAttestation
	q, e := optionsQuery(o)
	if e != nil {
		return out, e
	}
	n := nonce()
	q.Set("nonce", n)
	q.Set("include_tls_fingerprint", fmt.Sprint(!o.DisableTLSBinding))
	b, fp, e := c.get(ctx, "attestation/report", q)
	if e != nil {
		return out, e
	}
	var raw struct {
		Gateway json.RawMessage   `json:"gateway_attestation"`
		OHTTP   *OHTTPAttestation `json:"ohttp_attestation"`
	}
	if e = json.Unmarshal(b, &raw); e != nil {
		return out, failure("api.invalid_response", e)
	}
	a, e := decodeAttestation(raw.Gateway, false)
	if e != nil {
		return out, e
	}
	if a.ReportedQuoteData == "" || !sameHex(a.Nonce, n) || (a.SPKIFingerprint != "") == o.DisableTLSBinding {
		return out, failure("api.invalid_response", nil)
	}
	if !o.DisableTLSBinding && fp == "" {
		return out, failure("binding.spki_fingerprint_required", nil)
	}
	if o.SigningAlgo.isMLDSA() && a.Signer.SigningAlgo != o.SigningAlgo {
		return out, failure("signature.signer_mismatch", nil)
	}
	if o.DisableTLSBinding {
		fp = ""
	}
	return FetchedGatewayAttestation{a, ClientBinding{Nonce: n, SPKIFingerprint: fp}, raw.OHTTP}, nil
}

func (c *AttestationClient) FetchModelAttestations(ctx context.Context, model string, o FetchOptions) (FetchedModelAttestations, error) {
	var out FetchedModelAttestations
	if o.KeyMode != "" && (o.KeyMode != "ephemeral" || c.direct) {
		return out, failure("api.invalid_input", nil)
	}
	if o.KeyMode == "ephemeral" && o.SigningAlgo == "" {
		o.SigningAlgo = Ed25519
	}
	q, e := optionsQuery(o)
	if e != nil {
		return out, e
	}
	n := nonce()
	q.Set("nonce", n)
	q.Set("include_tls_fingerprint", "false")
	if !c.direct {
		if model == "" {
			return out, failure("api.invalid_input", nil)
		}
		q.Set("model", model)
		q.Set("provider", "near")
		if o.KeyMode != "" {
			q.Set("key_mode", o.KeyMode)
		}
	}
	b, _, e := c.get(ctx, "attestation/report", q)
	if e != nil {
		return out, e
	}
	var raw map[string]json.RawMessage
	if e = json.Unmarshal(b, &raw); e != nil || raw == nil {
		return out, failure("api.invalid_response", e)
	}
	field := "model_attestations"
	if c.direct {
		field = "all_attestations"
	}
	var entries []json.RawMessage
	if data, ok := raw[field]; ok {
		if e = json.Unmarshal(data, &entries); e != nil || entries == nil {
			return out, failure("api.invalid_response", e)
		}
	}
	var firstDecodeError error
	for _, entry := range entries {
		if c.direct {
			// Only the serving envelope supplies manager evidence. Discard nested
			// payloads before typed decoding, including unsupported future shapes.
			var nested map[string]json.RawMessage
			if e = json.Unmarshal(entry, &nested); e != nil || nested == nil {
				return out, failure("api.invalid_response", e)
			}
			delete(nested, "compose_manager_attestation")
			entry, e = json.Marshal(nested)
			if e != nil {
				return out, failure("api.invalid_response", e)
			}
		}
		a, e := decodeAttestation(entry, true)
		if e == nil && ((o.KeyMode != "ephemeral" && !sameHex(a.Nonce, n)) || a.SPKIFingerprint != "" || (c.direct && a.ModelName == "")) {
			e = failure("api.invalid_response", nil)
		}
		if e != nil {
			if o.KeyMode != "ephemeral" {
				return out, e
			}
			if firstDecodeError == nil {
				firstDecodeError = e
			}
			continue
		}
		out.Attestations = append(out.Attestations, a)
	}
	if len(out.Attestations) == 0 && firstDecodeError != nil {
		return out, firstDecodeError
	}
	if c.direct {
		a, e := decodeAttestation(b, true)
		if e != nil {
			return out, e
		}
		found := false
		for i := range out.Attestations {
			candidate := a
			candidate.ComposeManagerAttestation = nil
			if sameAttestation(candidate, out.Attestations[i]) {
				out.Attestations[i].ComposeManagerAttestation = a.ComposeManagerAttestation
				out.ServingAttestation = &out.Attestations[i]
				found = true
				break
			}
		}
		if !found {
			return out, failure("api.invalid_response", nil)
		}
	}
	if data := raw["ohttp_attestation"]; len(data) > 0 {
		if e = json.Unmarshal(data, &out.OHTTPAttestation); e != nil {
			return out, failure("api.invalid_response", e)
		}
	}
	out.ClientBinding = ClientBinding{Nonce: n}
	if o.KeyMode == "ephemeral" {
		out.ClientBinding.ModelName = model
		out.ClientBinding.KeyMode = o.KeyMode
		out.ClientBinding.SigningAlgo = o.SigningAlgo
	}
	return out, nil
}

// FetchCompletionSignature uses the client's configured credentials. Workspace-scoped
// lookup requires the completion's organization and workspace. A retryable 404 can
// also mean inaccessible or unowned historical data. This method does not retry or
// change credentials; bound application retries.
func (c *AttestationClient) FetchCompletionSignature(ctx context.Context, id string, algo SigningAlgo) (CompletionSignature, error) {
	var sig CompletionSignature
	if id == "" || id == "." || id == ".." {
		return sig, failure("api.invalid_input", nil)
	}
	q, e := optionsQuery(FetchOptions{SigningAlgo: algo})
	if e != nil {
		return sig, e
	}
	b, _, e := c.get(ctx, "signature/"+url.PathEscape(id), q)
	if e != nil {
		var sdk *Error
		if errors.As(e, &sdk) && sdk.Code == "api.http_status" && sdk.Details["status"] == http.StatusNotFound {
			sdk.Retryable = true
		}
		return sig, e
	}
	var raw struct {
		Kind      string      `json:"signature_kind"`
		Text      *string     `json:"text"`
		Signature *string     `json:"signature"`
		Algo      SigningAlgo `json:"signing_algo"`
		Address   string      `json:"signing_address"`
		ErrorCode string      `json:"error_code"`
		Message   string      `json:"message"`
	}
	if e = json.Unmarshal(b, &raw); e != nil {
		return sig, failure("api.invalid_response", e)
	}
	if raw.ErrorCode != "" {
		if raw.Text != nil || raw.Signature != nil || raw.Algo != "" || raw.Address != "" || raw.Kind != "" {
			return sig, failure("api.invalid_response", nil)
		}
		return sig, &Error{
			Code:    "api.completion_signature_unavailable",
			Details: map[string]any{"providerErrorCode": raw.ErrorCode, "providerMessage": raw.Message},
		}
	}
	if c.direct {
		if raw.Kind != "" && raw.Kind != "provider_tee" {
			return sig, failure("api.invalid_response", nil)
		}
		raw.Kind = "provider_tee"
	}
	if raw.Text == nil || raw.Signature == nil || (raw.Kind != "gateway" && raw.Kind != "provider_tee") {
		return sig, failure("api.invalid_response", nil)
	}
	sig = CompletionSignature{raw.Kind, *raw.Text, *raw.Signature, SigningIdentity{raw.Algo, raw.Address}}
	if algo.isMLDSA() && sig.Signer.SigningAlgo == algo {
		if _, e = hexSize(sig.Signer.SigningAddress, 64); e != nil {
			return sig, failure("api.invalid_response", e)
		}
		return sig, nil
	}
	if _, e = signingBytes(sig.Signer); e != nil {
		return sig, failure("api.invalid_response", e)
	}
	return sig, nil
}

func decodeAttestation(data []byte, model bool) (Attestation, error) {
	a, e := decodeEvidence(data, model)
	if e != nil {
		return a, e
	}
	if a.Signer.SigningAlgo.isMLDSA() {
		if _, e = hexSize(a.Signer.SigningAddress, 64); e != nil {
			return a, failure("api.invalid_response", e)
		}
		return a, nil
	}
	if _, e = signingBytes(a.Signer); e != nil {
		return a, failure("api.invalid_response", e)
	}
	return a, nil
}

func decodeEvidence(data []byte, model bool) (Attestation, error) {
	var a Attestation
	var raw struct {
		Nonce    string          `json:"request_nonce"`
		Algo     SigningAlgo     `json:"signing_algo"`
		Address  string          `json:"signing_address"`
		Dstack   json.RawMessage `json:"dstack_attestation"`
		Quote    string          `json:"intel_quote"`
		EventLog json.RawMessage `json:"event_log"`
		Info     struct {
			VMConfig   any             `json:"vm_config"`
			TCB        json.RawMessage `json:"tcb_info"`
			InstanceID string          `json:"instance_id"`
		} `json:"info"`
		Manager       *ComposeManagerAttestation `json:"compose_manager_attestation"`
		Report        string                     `json:"report_data"`
		PublicKey     string                     `json:"signing_public_key"`
		EncryptionKey string                     `json:"encryption_public_key"`
		GPU           *string                    `json:"nvidia_payload"`
		FP            string                     `json:"tls_cert_fingerprint"`
		Model         string                     `json:"model_name"`
		KeyMode       string                     `json:"key_mode"`
	}
	if e := json.Unmarshal(data, &raw); e != nil {
		return a, failure("api.invalid_response", e)
	}
	if raw.Manager != nil && (raw.Manager.Actions == nil || raw.Manager.Nonce == "" || raw.Manager.IntelQuote == "" || len(raw.Manager.EventLog) == 0 || raw.Manager.ActionsHash == "") {
		return a, failure("api.invalid_response", nil)
	}
	var encoded string
	if json.Unmarshal(raw.Info.TCB, &encoded) == nil {
		raw.Info.TCB = []byte(encoded)
	}
	var tcb struct {
		Compose *string `json:"app_compose"`
	}
	if e := json.Unmarshal(raw.Info.TCB, &tcb); e != nil || tcb.Compose == nil {
		return a, failure("api.invalid_response", e)
	}
	vmConfig, _ := raw.Info.VMConfig.(string)
	var dstack string
	if model && raw.Dstack != nil {
		if err := json.Unmarshal(raw.Dstack, &dstack); err != nil || dstack == "" {
			return a, failure("api.invalid_response", err)
		}
		if raw.EventLog == nil {
			raw.EventLog = json.RawMessage("[]")
		}
	} else if raw.Quote == "" || len(raw.EventLog) == 0 {
		return a, failure("api.invalid_response", nil)
	}
	a = Attestation{
		VMConfig:                  vmConfig,
		ComposeManagerAttestation: raw.Manager,
		Nonce:                     raw.Nonce,
		Signer:                    SigningIdentity{raw.Algo, raw.Address},
		DstackAttestation:         dstack,
		IntelQuote:                raw.Quote,
		EventLog:                  raw.EventLog,
		AppCompose:                *tcb.Compose,
		ReportedQuoteData:         raw.Report,
		SigningPublicKey:          raw.PublicKey,
		EncryptionPublicKey:       raw.EncryptionKey,
		NvidiaPayload:             raw.GPU,
		SPKIFingerprint:           raw.FP,
		ModelName:                 raw.Model,
		KeyMode:                   raw.KeyMode,
		InstanceID:                raw.Info.InstanceID,
	}
	if _, e := hexSize(a.Nonce, 32); e != nil {
		return a, failure("api.invalid_response", e)
	}
	return a, nil
}

// NewPinnedTransport clones a standard HTTP transport and enforces the quote-
// authenticated SPKI pin during TLS handshake, before request bytes are sent.
func NewPinnedTransport(base *http.Transport, fingerprint string) (*http.Transport, error) {
	return newPinnedTransport(base, fingerprint, nil)
}

func newPinnedTransport(base *http.Transport, fingerprint string, onMismatch func()) (*http.Transport, error) {
	expected, e := hexSize(fingerprint, 32)
	if e != nil {
		return nil, e
	}
	if base == nil {
		base = http.DefaultTransport.(*http.Transport)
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
			if onMismatch != nil {
				onMismatch()
			}
			return failure("binding.spki_fingerprint_mismatch", nil)
		}
		return nil
	}
	return t, nil
}

// FindModelAttestationsForSignature returns every verified report sharing the
// response signer. Use VerifyModelResponse to verify the signature.
func FindModelAttestationsForSignature(items []VerifiedAttestation, sig CompletionSignature) ([]VerifiedAttestation, error) {
	matches, err := matchingModelAttestations(items, sig)
	for i := range matches {
		matches[i] = cloneAttestation(matches[i])
	}
	return matches, err
}

func matchingModelAttestations(items []VerifiedAttestation, sig CompletionSignature) ([]VerifiedAttestation, error) {
	var matches []VerifiedAttestation
	if sig.Kind != "provider_tee" {
		return nil, failure("api.invalid_input", nil)
	}
	for _, a := range items {
		if a.Signer.SigningAlgo == sig.Signer.SigningAlgo && sameHex(a.Signer.SigningAddress, sig.Signer.SigningAddress) {
			matches = append(matches, a)
		}
	}
	if len(matches) == 0 {
		return nil, detail("api.model_attestation_not_found", "matches", 0)
	}
	return matches, nil
}

// Compare parsed event logs so JSON whitespace/key ordering cannot affect routing.
// UseNumber preserves large integer values, and arrays remain ordered.
func sameAttestation(a, b Attestation) bool {
	parse := func(raw json.RawMessage, dstack string) (any, error) {
		if raw == nil && dstack != "" {
			return []any{}, nil
		}
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		var value any
		err := d.Decode(&value)
		return value, err
	}
	x, ex := parse(a.EventLog, a.DstackAttestation)
	y, ey := parse(b.EventLog, b.DstackAttestation)
	a.EventLog, b.EventLog = nil, nil
	return ex == nil && ey == nil && reflect.DeepEqual(a, b) && reflect.DeepEqual(x, y)
}
