package nearai

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

// PreparedE2EERequest holds an encrypted request and decrypts its response.
// Authenticate the model key separately and retain the wire bytes for signature verification.
type PreparedE2EERequest = PreparedE2EEChatRequest

// PreparedE2EEChatRequest is the original name for PreparedE2EERequest.
type PreparedE2EEChatRequest struct {
	Request       *http.Request
	key           e2eeKey
	version       E2EEVersion
	v4Nonce       [16]byte
	v4Shared      []byte
	v4Endpoint    string
	v4OuterStream bool
}

func decodeInferenceRequest(body []byte) (map[string]any, error) {
	raw := bytes.TrimPrefix(body, []byte("\ufeff"))
	parsed, err := decodeObject(raw)
	if err != nil && (!json.Valid(raw) || !utf8.Valid(raw)) {
		return nil, invalidOption("request body", "invalid_json")
	}
	if model, ok := parsed["model"].(string); !ok || model == "" {
		return nil, invalidOption("request body", "unsupported_value")
	}
	return parsed, nil
}

// PrepareE2EEChatRequest encrypts a Chat request using the default E2EE version.
func PrepareE2EEChatRequest(req *http.Request, key E2EEModelKey, keyMode ...string) (*PreparedE2EEChatRequest, error) {
	return PrepareE2EEChatRequestWithVersion(req, key, 0, keyMode...)
}

func prepareE2EEV3ChatRequest(req *http.Request, key E2EEModelKey) (*PreparedE2EEChatRequest, error) {
	if req.Method != "POST" || req.Body == nil {
		return nil, failure("api.invalid_input", nil)
	}
	b, e := io.ReadAll(req.Body)
	if e != nil {
		return nil, e
	}
	body, e := decodeInferenceRequest(b)
	if e != nil {
		return nil, e
	}
	clientKey, e := newE2EEKey(key.SigningAlgo)
	if e != nil {
		return nil, e
	}
	aad, e := requestAAD(key.SigningAlgo, clientKey.public)
	if e != nil {
		return nil, e
	}
	if e = encryptChat(body, key, aad); e != nil {
		return nil, e
	}
	encoded, e := json.Marshal(body)
	if e != nil {
		return nil, e
	}
	r := req.Clone(req.Context())
	r.Header = make(http.Header)
	for k, v := range req.Header {
		r.Header[http.CanonicalHeaderKey(k)] = append([]string(nil), v...)
	}
	r.Body = io.NopCloser(bytes.NewReader(encoded))
	r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(encoded)), nil }
	r.ContentLength = int64(len(encoded))
	r.TransferEncoding = nil
	r.Trailer = nil
	removeBodyHeaders(r.Header)
	removeE2EEHeaders(r.Header)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Signing-Algo", string(key.SigningAlgo))
	r.Header.Set("X-Client-Pub-Key", clientKey.public)
	r.Header.Set("X-Model-Pub-Key", key.PublicKey)
	r.Header.Set("X-Encrypt-All-Fields", "true")
	r.Header.Set(NoAliasingHeader, "true")
	r.Header.Set("X-Encryption-Version", "3")
	return &PreparedE2EEChatRequest{Request: r, key: clientKey, version: E2EEVersion3}, nil
}

func (p *PreparedE2EERequest) DecryptJSON(wire []byte) ([]byte, error) {
	wire = bytes.TrimPrefix(wire, []byte("\ufeff"))
	if p.version == E2EEVersion4 {
		if p.v4OuterStream {
			return nil, failure("e2ee.decryption_failed", nil)
		}
		body, e := decodeObject(wire)
		if e != nil {
			return nil, e
		}
		return decryptV4Response(body, p.key.algo, p.key.public, p.v4Shared, p.v4Nonce, p.v4Endpoint)
	}
	body, e := decodeObject(wire)
	if e != nil {
		return nil, e
	}
	if e = decryptChat(body, p.key, false); e != nil {
		return nil, e
	}
	return json.Marshal(body)
}

func resolveV4EndpointPath(path string) (string, error) {
	for _, supported := range e2eeV4SupportedEndpoints {
		if path == supported || strings.HasSuffix(path, supported) {
			return supported, nil
		}
	}
	return "", failure("api.invalid_input", nil)
}

// PrepareE2EEChatRequestWithVersion prepares a Chat Completions request using
// the selected E2EE protocol version (E2EEVersion3 or E2EEVersion4).
// An optional keyMode may be "ephemeral", which requires v4.
func PrepareE2EEChatRequestWithVersion(req *http.Request, key E2EEModelKey, version E2EEVersion, keyMode ...string) (*PreparedE2EEChatRequest, error) {
	if len(keyMode) > 1 || (len(keyMode) == 1 && keyMode[0] != "" && (keyMode[0] != "ephemeral" || (version != 0 && version != E2EEVersion4))) {
		return nil, failure("api.invalid_input", nil)
	}
	if version == E2EEVersion3 {
		return prepareE2EEV3ChatRequest(req, key)
	}
	if version == 0 || version == E2EEVersion4 {
		return PrepareE2EEV4Request(req, key, "/v1/chat/completions", keyMode...)
	}
	return nil, failure("api.invalid_input", nil)
}

func canonicalModelKey(key ModelKey) (ModelKey, error) {
	_, public, err := canonicalReplyKey(key.SigningAlgo, key.PublicKey)
	if err != nil {
		return ModelKey{}, err
	}
	if key.SigningAlgo == ECDSA {
		public = public[1:]
	}
	key.PublicKey = hex.EncodeToString(public)
	return key, nil
}

// PrepareE2EEV4Request wraps and encrypts any supported E2EE v4 JSON request.
// When endpointPath is empty, it is inferred from req.URL.Path.
// An optional keyMode may be "ephemeral" for Gateway Chat Completions.
func PrepareE2EEV4Request(req *http.Request, key ModelKey, endpointPath string, keyMode ...string) (*PreparedE2EERequest, error) {
	if len(keyMode) > 1 || (len(keyMode) == 1 && keyMode[0] != "" && keyMode[0] != "ephemeral") {
		return nil, failure("api.invalid_input", nil)
	}
	if req.Method != "POST" || req.Body == nil {
		return nil, failure("api.invalid_input", nil)
	}
	var err error
	if endpointPath == "" {
		endpointPath, err = resolveV4EndpointPath(req.URL.Path)
	} else {
		endpointPath, err = resolveV4EndpointPath(endpointPath)
	}
	if err != nil {
		return nil, err
	}
	if len(keyMode) == 1 && keyMode[0] == "ephemeral" {
		if endpointPath != "/v1/chat/completions" {
			return nil, failure("api.invalid_input", nil)
		}
		key, err = canonicalModelKey(key)
		if err != nil {
			return nil, err
		}
	}
	b, e := io.ReadAll(req.Body)
	if e != nil {
		return nil, e
	}
	body, e := decodeInferenceRequest(b)
	if e != nil {
		return nil, e
	}
	outerModel, ok := body["model"].(string)
	if !ok || strings.TrimSpace(outerModel) == "" {
		return nil, failure("api.invalid_input", nil)
	}
	supportsStream := e2eeV4SupportsStream(endpointPath)
	outerStream := false
	if supportsStream {
		if rawStream, exists := body["stream"]; exists && rawStream != nil {
			sb, ok := rawStream.(bool)
			if !ok {
				return nil, failure("api.invalid_input", nil)
			}
			outerStream = sb
		}
	}
	clientKey, e := newE2EEKey(key.SigningAlgo)
	if e != nil {
		return nil, e
	}
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return nil, e
	}
	aad, e := buildV4RequestAAD(key.SigningAlgo, clientKey.public, endpointPath, outerModel, outerStream)
	if e != nil {
		return nil, e
	}
	frame, e := encodeV4RequestFrame(uint64(time.Now().Unix()), nonce, bytes.TrimPrefix(b, []byte("\ufeff")))
	if e != nil {
		return nil, e
	}
	ct, sharedSecret, e := encryptBytesWithAADAndSharedSecret(frame, key, aad)
	if e != nil {
		return nil, e
	}
	outer := map[string]any{
		"model":             outerModel,
		"encrypted_request": ct,
	}
	if supportsStream {
		outer["stream"] = outerStream
	}
	encoded, e := json.Marshal(outer)
	if e != nil {
		return nil, e
	}
	r := req.Clone(req.Context())
	r.Header = make(http.Header)
	for k, v := range req.Header {
		r.Header[http.CanonicalHeaderKey(k)] = append([]string(nil), v...)
	}
	r.Body = io.NopCloser(bytes.NewReader(encoded))
	r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(encoded)), nil }
	r.ContentLength = int64(len(encoded))
	r.TransferEncoding = nil
	r.Trailer = nil
	removeBodyHeaders(r.Header)
	removeE2EEHeaders(r.Header)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Signing-Algo", string(key.SigningAlgo))
	r.Header.Set("X-Client-Pub-Key", clientKey.public)
	r.Header.Set("X-Model-Pub-Key", key.PublicKey)
	r.Header.Set(NoAliasingHeader, "true")
	r.Header.Set("X-Encryption-Version", "4")
	if len(keyMode) == 1 && keyMode[0] != "" {
		r.Header.Set("X-Key-Mode", keyMode[0])
	}
	return &PreparedE2EERequest{
		Request:       r,
		key:           clientKey,
		version:       E2EEVersion4,
		v4Nonce:       nonce,
		v4Shared:      sharedSecret,
		v4Endpoint:    endpointPath,
		v4OuterStream: outerStream,
	}, nil
}

// DecryptSSE streams protocol fields while retaining SSE controls. It owns source.
func (p *PreparedE2EERequest) DecryptSSE(source io.ReadCloser) io.ReadCloser {
	dec, fin := p.newSSEDecryptor()
	return &sseReader{
		source:     source,
		reader:     bufio.NewReader(source),
		decrypt:    dec,
		strictTail: p.version == E2EEVersion4,
		finish:     fin,
	}
}
