package nearai

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// pqClient verifies the model quote and receipt. Set one verifier only when
// replacing the built-in attestation policy. Keep client options immutable.
type pqClient struct {
	users   int // Protected by the owning inference client's mutex.
	headers http.Header
	options InferenceOptions
	// A nil TTL uses one hour. Zero disables caching.
	AttestationCacheTTL *time.Duration
	evidence            atomic.Pointer[pqEvidence]
	attesting           chan struct{}
	HTTP                *http.Client
	BaseURL             string
	APIKey              string
	Algorithm           string
	VerifyQuote         func(context.Context, json.RawMessage) ([]byte, error)
	// VerifyQuoteWithChallenge receives independent copies of the report and the original challenge.
	VerifyQuoteWithChallenge func(context.Context, json.RawMessage, []byte) ([]byte, error)
}

func invalidCiphertext() error { return failure("e2ee.decryption_failed", nil) }

var pqLookupID = regexp.MustCompile("^[-A-Za-z0-9_.:]{1,255}$")

func pqDigest(b []byte) string {
	sum := sha512.Sum512(b)
	return hex.EncodeToString(sum[:])
}

type pqRecord struct {
	ID, Algorithm, Address, PublicKey, Text string
}

const maxPQClients = 32

type pqClientKey struct{ algorithm, model string }

func (c *inferenceClient) modelTransport(ctx context.Context, model string, refresh bool) (*session, *pqClient, pqClientKey, error) {
	key := pqClientKey{string(c.options.SigningAlgo), model}
	if model == "" {
		return nil, nil, key, invalidCiphertext()
	}
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return nil, nil, key, failure("api.client_closed", nil)
	}

	open := func(ctx context.Context) (*session, error) {
		gateway, _, err := c.verifiedGateway(ctx)
		return gateway, err
	}
	var gateway *session
	var err error
	if c.options.DisableTLSBinding || c.attestationTTL == 0 {
		gateway, err = open(ctx)
	} else {
		gateway, err = c.loadSession(ctx, gatewaySessionKey, refresh, open)
	}
	if err != nil {
		return nil, nil, key, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, nil, key, failure("api.client_closed", nil)
	}
	if refresh {
		delete(c.pqClients, key)
		delete(c.pqPending, key)
	}
	client := c.pqClients[key]
	if client == nil {
		client = c.pqPending[key]
	}
	if client == nil {
		client = &pqClient{
			Algorithm:           key.algorithm,
			AttestationCacheTTL: &c.attestationTTL,
			attesting:           make(chan struct{}, 1),
			BaseURL:             c.api.base.String(),
			HTTP:                c.api.http,
			headers:             c.api.headers,
			options:             c.options,
		}
		if c.pqPending == nil {
			c.pqPending = make(map[pqClientKey]*pqClient)
		}
		c.pqPending[key] = client
	}
	client.users++
	return gateway, client, key, nil
}

func (c *inferenceClient) releasePQClient(key pqClientKey, client *pqClient) {
	c.mu.Lock()
	defer c.mu.Unlock()
	client.users--
	if c.pqPending[key] == client && client.users == 0 {
		delete(c.pqPending, key)
	}
}

// A mismatch can refresh reused evidence once, before any inference POST.
var errRefreshPQEvidence = errors.New("refresh cached attestation evidence")

type pqPreflight struct {
	cachedGateway *session
	catalog       *goldenMeasurementsCatalog
	refresh       bool
}

func (c *inferenceClient) pqPreflight(refresh bool) *pqPreflight {
	check := &pqPreflight{refresh: refresh}
	if !refresh && c.options.goldenMeasurements != nil {
		c.mu.Lock()
		check.cachedGateway = c.sessions[gatewaySessionKey]
		c.mu.Unlock()
	}
	return check
}

func (c *inferenceClient) checkPQMeasurements(ctx context.Context, check *pqPreflight, gateway *session, model VerifiedAttestation, modelHit bool) (*goldenMeasurementsResult, error) {
	verifier := c.options.goldenMeasurements
	if verifier == nil {
		return nil, nil
	}
	evidence := gateway.result
	evidence.Models = []VerifiedAttestation{model}
	selected := cloneResult(evidence)

	var builtIn *goldenVerifier
	switch v := verifier.(type) {
	case *goldenVerifier:
		builtIn = v
	case *goldenMeasurementsCatalog:
		builtIn = &goldenVerifier{fixed: v}
	default:
		return verifyGoldenMeasurements(ctx, *selected.Gateway, selected.Models, verifier)
	}

	shared := context.WithoutCancel(ctx)
	var hit bool
	if check.catalog == nil {
		var err error
		check.catalog, hit, err = builtIn.get(ctx, shared, check.refresh)
		if err != nil {
			return nil, err
		}
	}

	result, err := builtIn.match(ctx, shared, check.catalog, *selected.Gateway, selected.Models)
	if check.refresh || !shouldRefreshGoldenInputs(err) {
		return result, err
	}
	if hit {
		check.catalog = nil
	}
	if modelHit || gateway == check.cachedGateway {
		return nil, errRefreshPQEvidence
	}
	if hit {
		catalog, _, err := builtIn.get(ctx, shared, true)
		if err != nil {
			return nil, err
		}
		return builtIn.match(ctx, shared, catalog, *selected.Gateway, selected.Models)
	}
	return nil, err
}

func (c *inferenceClient) verifyPQ(ctx context.Context, model string, refresh bool) (AttestationVerificationResult, error) {
	check := c.pqPreflight(refresh)
	result, err := c.verifyPQAttempt(ctx, model, check)
	if errors.Is(err, errRefreshPQEvidence) {
		check.refresh = true
		return c.verifyPQAttempt(ctx, model, check)
	}
	return result, err
}

func (c *inferenceClient) verifyPQAttempt(ctx context.Context, model string, check *pqPreflight) (AttestationVerificationResult, error) {
	gateway, client, key, err := c.modelTransport(ctx, model, check.refresh)
	if err != nil {
		return AttestationVerificationResult{}, err
	}
	defer c.releasePQClient(key, client)
	x := pqExchange{model: model}
	_, _, err = client.attest(ctx, &x, client.transport(gateway.api.http))
	if err != nil {
		return AttestationVerificationResult{}, err
	}
	c.cachePQClient(key, client)
	result := gateway.result
	result.Models = []VerifiedAttestation{x.verified}
	result.VerifiedAt = time.Now()
	result.goldenMeasurements, err = c.checkPQMeasurements(ctx, check, gateway, x.verified, x.cached)
	if err != nil {
		return AttestationVerificationResult{}, err
	}
	return cloneResult(result), nil
}

func (c *inferenceClient) sendPQ(req *http.Request, path, model string, body []byte, generation uint64) (*http.Response, error) {
	ctx, cancel := context.WithCancel(req.Context())
	stop := context.AfterFunc(c.ctx, cancel)
	release := func() { stop(); cancel() }
	check := c.pqPreflight(false)
	response, err := c.sendPQAttempt(ctx, req, path, model, body, generation, check)
	if errors.Is(err, errRefreshPQEvidence) {
		check.refresh = true
		response, err = c.sendPQAttempt(ctx, req, path, model, body, generation, check)
	}
	if err != nil {
		release()
		return nil, err
	}
	response.Body = &cancelBody{ReadCloser: response.Body, cancel: release}
	return response, nil
}

func (c *inferenceClient) sendPQAttempt(ctx context.Context, req *http.Request, path, model string, body []byte, generation uint64, check *pqPreflight) (*http.Response, error) {
	gateway, client, key, err := c.modelTransport(ctx, model, check.refresh)
	if err != nil {
		return nil, err
	}

	defer c.releasePQClient(key, client)
	callbacks := &pqCallbacks{
		headers:  req.Header.Clone(),
		reserve:  func(id string) (func(), error) { return c.reserveID(id, generation) },
		register: func(id string, receipt responseRecord) error { return c.storeResponse(id, generation, receipt) },
	}
	if c.options.goldenMeasurements != nil {
		callbacks.checkMeasurements = func(model VerifiedAttestation, cached bool) error {
			_, err := c.checkPQMeasurements(ctx, check, gateway, model, cached)
			return err
		}
	}
	response, err := client.exchange(ctx, path, body, gateway.api.http, callbacks)
	c.cachePQClient(key, client)
	return response, err
}

// Only verified evidence should take a cache slot. Evict the oldest
// attestation first, leaving any in-flight request free to finish.
func (c *inferenceClient) cachePQClient(key pqClientKey, client *pqClient) {
	evidence := client.evidence.Load()
	if evidence == nil || time.Since(evidence.started) >= c.attestationTTL {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.pqClients[key] != nil || c.pqPending[key] != client {
		return
	}
	if len(c.pqClients) >= maxPQClients {
		var oldest pqClientKey
		var started time.Time
		for k, cached := range c.pqClients {
			e := cached.evidence.Load()
			if e == nil {
				oldest = k
				break
			}
			if started.IsZero() || e.started.Before(started) {
				oldest, started = k, e.started
			}
		}
		delete(c.pqClients, oldest)
	}
	c.pqClients[key] = client
	delete(c.pqPending, key)
}

func setPQHeaders(headers http.Header, algorithm, pin string) {
	removeBodyHeaders(headers)
	removeE2EEHeaders(headers)
	headers.Set("Content-Type", "application/json")
	headers.Set("X-Encryption-Version", "4")
	headers.Set("X-Signing-Algo", algorithm)
	headers.Set("X-Key-Mode", "ephemeral")
	headers.Set("X-No-Aliasing", "true")
	headers.Set("X-Model-Pub-Key", pin)
}

func (c *pqClient) send(ctx context.Context, path string, body []byte, pin string, extra http.Header) (*http.Response, error) {
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
	}
	endpoint := c.BaseURL + strings.TrimPrefix(path, "/v1/")
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if c.headers != nil {
		req.Header = c.headers.Clone()
	}
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	if body != nil {
		for name, values := range extra {
			name = http.CanonicalHeaderKey(name)
			switch name {
			case "Authorization", "Proxy-Authorization", "Api-Key", "X-Api-Key", "Cookie", "Host":
				continue
			}
			req.Header[name] = slices.Clone(values)
		}
		setPQHeaders(req.Header, c.Algorithm, pin)
	}
	client := *c.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		if body != nil && ctx.Err() == nil {
			return nil, classifySendError(err)
		}
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		defer resp.Body.Close()
		if body == nil && strings.HasPrefix(path, "/v1/signature/") {
			return nil, &Error{
				Code:      "api.http_status",
				Details:   map[string]any{"status": resp.StatusCode, "resource": "completion_signature"},
				Retryable: resp.Header.Get("X-Should-Retry") != "false" && transientReceiptStatus(resp.StatusCode),
			}
		}
		code := "replica_error"
		if body != nil && (resp.StatusCode == 409 || resp.StatusCode == 429 || resp.StatusCode == 503) {
			raw, readErr := pqRead(resp.Body, 64<<10)
			if readErr == nil {
				switch {
				case resp.StatusCode == 409 && isStaleModelKey(raw):
					code = staleModelKeyCode
				case resp.StatusCode != 409 && isEphemeralReplicaUnavailable(raw):
					code = "ephemeral_replica_unavailable"
				}
			}
		}
		statusErr := &Error{
			Code:      "api.http_status",
			Details:   map[string]any{"status": resp.StatusCode, "providerErrorCode": code},
			Retryable: transientReceiptStatus(resp.StatusCode) || code == staleModelKeyCode,
		}
		if body != nil && code == "replica_error" {
			statusErr.Cause = retryStatusCause(resp)
		}
		return nil, statusErr
	}
	return resp, nil
}

func (c *pqClient) get(ctx context.Context, path string) ([]byte, bool, error) {
	resp, err := c.send(ctx, path, nil, "", nil)
	if err != nil {
		return nil, true, err
	}
	defer resp.Body.Close()

	data, err := pqRead(resp.Body, 8<<20)
	return data, resp.Header.Get("X-Should-Retry") != "false", err
}

func pqRead(r io.Reader, max int64) ([]byte, error) {
	data, e := io.ReadAll(io.LimitReader(r, max+1))
	if int64(len(data)) > max {
		return nil, invalidCiphertext()
	}
	return data, e
}

type pqExchange struct {
	cached      bool
	verified    VerifiedAttestation
	path, model string
	stream      bool
	streamID    string
	id          [16]byte
	pin         []byte
	sender      *hpke.Sender
	salt        []byte
}

type pqCandidate struct {
	verified                 VerifiedAttestation
	encryption, signing, pin []byte
}

type pqEvidence struct {
	retired                [][64]byte
	candidates             []pqCandidate
	base, model, algorithm string
	started                time.Time
	nonce, body            []byte
}

func (c *pqClient) attest(ctx context.Context, x *pqExchange, transport *pqClient) ([]byte, []byte, error) {
	ttl := time.Hour
	if c.AttestationCacheTTL != nil {
		ttl = *c.AttestationCacheTTL
	}
	// Only serialize the cache fill for this model and profile. A cancelled
	// waiter leaves the active verification and all other requests alone.
	if c.attesting != nil && ttl > 0 {
		select {
		case c.attesting <- struct{}{}:
			defer func() { <-c.attesting }()
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
	}
	cached := c.evidence.Load()
	if cached != nil && cached.base == c.BaseURL && cached.model == x.model && cached.algorithm == c.Algorithm &&
		time.Since(cached.started) < ttl {
		encryption, signing, err := c.selectCandidate(ctx, x, cached, cached, ttl)
		if err == nil || len(cached.retired) == 0 || ctx.Err() != nil {
			x.cached = err == nil
			return encryption, signing, err
		}
	}

	// Start a new challenge when no eligible candidate remains.
	started := time.Now()
	nonce := make([]byte, 32)
	rand.Read(nonce)
	query := url.Values{
		"model":        {x.model},
		"signing_algo": {c.Algorithm},
		"key_mode":     {"ephemeral"},
		"nonce":        {hex.EncodeToString(nonce)},
	}

	body, _, err := transport.get(ctx, "/v1/attestation/report?"+query.Encode())
	if err != nil {
		return nil, nil, err
	}
	entry := &pqEvidence{
		base: c.BaseURL, model: x.model, algorithm: c.Algorithm,
		started: started, nonce: nonce, body: body,
	}
	return c.selectCandidate(ctx, x, entry, cached, ttl)
}

func (c *pqClient) selectCandidate(ctx context.Context, x *pqExchange, entry, cached *pqEvidence, ttl time.Duration) ([]byte, []byte, error) {
	if !c.customVerifier() && entry == cached {
		if len(entry.candidates) == 0 {
			return nil, nil, failure("api.stale_model_key", nil)
		}
		return x.useCandidate(entry.candidates[0])
	}

	var wrapper struct {
		Reports []json.RawMessage `json:"model_attestations"`
	}
	if json.Unmarshal(entry.body, &wrapper) != nil {
		return nil, nil, invalidCiphertext()
	}

	var candidates []pqCandidate
	var rejection, collateralErr error
	for _, report := range wrapper.Reports {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		candidate := pqExchange{model: x.model}
		encryption, signing, err := c.selectKeys(ctx, &candidate, entry, report)
		if err != nil {
			var sdkErr *Error
			if errors.As(err, &sdkErr) && sdkErr.Code == "quote.collateral_unavailable" && sdkErr.Retryable {
				collateralErr = err
			} else {
				rejection = err
			}
			continue
		}
		candidates = append(candidates, pqCandidate{
			encryption: encryption, signing: signing,
			pin: candidate.pin, verified: candidate.verified,
		})
	}
	if len(candidates) == 0 {
		if rejection == nil && collateralErr != nil {
			return nil, nil, collateralErr
		}
		return nil, nil, failure("binding.model_public_key_mismatch", rejection)
	}

	// Randomize once per session. Custom verifiers recheck the active key on reuse.
	mathrand.Shuffle(len(candidates), func(i, j int) {
		candidates[i], candidates[j] = candidates[j], candidates[i]
	})
	if len(entry.candidates) > 0 {
		for i, candidate := range candidates {
			if bytes.Equal(candidate.pin, entry.candidates[0].pin) {
				candidates[0], candidates[i] = candidates[i], candidates[0]
				break
			}
		}
	}
	selected := candidates[0]
	if ttl > 0 {
		next := *entry
		next.candidates = candidates
		if !c.evidence.CompareAndSwap(cached, &next) && c.retired(selected.encryption, selected.signing) {
			return nil, nil, failure("api.stale_model_key", nil)
		}
	}
	return x.useCandidate(selected)
}

func (x *pqExchange) useCandidate(candidate pqCandidate) ([]byte, []byte, error) {
	x.pin, x.verified = candidate.pin, candidate.verified
	return candidate.encryption, candidate.signing, nil
}

func (c *pqClient) customVerifier() bool {
	return c.VerifyQuote != nil || c.VerifyQuoteWithChallenge != nil
}

func (c *pqClient) authenticate(ctx context.Context, report json.RawMessage, x *pqExchange, nonce []byte) ([]byte, error) {
	if c.VerifyQuoteWithChallenge != nil {
		return c.VerifyQuoteWithChallenge(ctx, bytes.Clone(report), bytes.Clone(nonce))
	}
	if c.VerifyQuote != nil {
		return c.VerifyQuote(ctx, bytes.Clone(report))
	}
	a, err := decodeEvidence(report, true)
	if err != nil {
		return nil, err
	}
	binding := ClientBinding{Nonce: hex.EncodeToString(nonce), ModelName: x.model, KeyMode: "ephemeral", SigningAlgo: SigningAlgo(c.Algorithm)}
	x.verified, err = VerifyModelAttestation(ctx, a, binding, c.options.modelOptions(x.model))
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(x.verified.ModelKeyID)
}

func (c *pqClient) selectKeys(ctx context.Context, x *pqExchange, entry *pqEvidence, report json.RawMessage) ([]byte, []byte, error) {
	var keys struct {
		Nonce      string `json:"request_nonce"`
		Encryption string `json:"encryption_public_key"`
		Signing    string `json:"signing_public_key"`
		Address    string `json:"signing_address"`
		Profile    string `json:"signing_algo"`
		Mode       string `json:"key_mode"`
		Model      string `json:"model_name"`
	}
	if json.Unmarshal(report, &keys) != nil || keys.Profile != c.Algorithm || keys.Mode != "ephemeral" || keys.Model != x.model || keys.Nonce != hex.EncodeToString(entry.nonce) {
		return nil, nil, invalidCiphertext()
	}
	encryption, err := hex.DecodeString(keys.Encryption)
	if err != nil {
		return nil, nil, invalidCiphertext()
	}
	signing, err := hex.DecodeString(keys.Signing)
	if err != nil || pqDigest(signing) != keys.Address {
		return nil, nil, invalidCiphertext()
	}
	if len(entry.retired) > 0 && slices.Contains(entry.retired, sha512.Sum512(bytes.Join([][]byte{encryption, signing}, nil))) {
		return nil, nil, invalidCiphertext()
	}
	data, err := c.authenticate(ctx, report, x, entry.nonce)
	if err != nil {
		return nil, nil, err
	}
	if !c.customVerifier() {
		x.pin = data
		return encryption, signing, nil
	}
	pin, err := verifyPQModelBinding(c.Algorithm, x.model, encryption, signing, entry.nonce, nil, data)
	if err != nil {
		return nil, nil, err
	}
	x.pin, err = hex.DecodeString(pin)
	return encryption, signing, err
}

func pqFlag(b bool) byte {
	if b {
		return 1
	}
	return 0
}

func (x *pqExchange) seal(raw, encryption []byte) ([]byte, error) {
	public, err := hpke.MLKEM768X25519().NewPublicKey(encryption)
	if err != nil {
		return nil, err
	}
	rand.Read(x.id[:])
	frame, err := encodeV4RequestFrame(uint64(time.Now().Unix()), x.id, raw)
	if err != nil {
		return nil, err
	}

	aad := bytes.Join([][]byte{append([]byte(e2eeV4RequestDomain), x.pin...), []byte(x.path), []byte(x.model), {pqFlag(x.stream)}}, []byte{0})
	enc, sender, err := hpke.NewSender(public, hpke.HKDFSHA256(), hpke.AES256GCM(), aad)
	if err != nil {
		return nil, err
	}
	x.sender = sender
	ciphertext, err := sender.Seal(aad, frame)
	if err != nil {
		return nil, err
	}
	outer := map[string]any{"model": x.model, "encrypted_request": hex.EncodeToString(append(enc, ciphertext...))}
	if e2eeV4SupportsStream(x.path) {
		outer["stream"] = x.stream
	}
	return json.Marshal(outer)
}

func (x *pqExchange) open(raw []byte, kind byte, seq uint64) (json.RawMessage, error) {
	field := []string{"", "encrypted_response", "encrypted_event", "encrypted_end", "encrypted_abort"}[kind]

	var outer map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if !json.Valid(raw) || decoder.Decode(&outer) != nil {
		return nil, invalidCiphertext()
	}
	if id, ok := outer["id"].(string); x.stream && ok && strings.TrimSpace(id) == "" {
		delete(outer, "id")
	}
	if validateV4OuterEnvelope(outer, field) != nil {
		return nil, invalidCiphertext()
	}
	encoded, _ := outer[field].(string)
	blob, err := hex.DecodeString(encoded)
	if err != nil || len(blob) < 32 || seq >= 1<<32-1 {
		return nil, invalidCiphertext()
	}
	if x.salt != nil && !bytes.Equal(x.salt, blob[:16]) {
		return nil, invalidCiphertext()
	}
	x.salt = blob[:16]
	suffix := string([]byte{0, x.pin[0]}) + string(x.id[:]) + string(x.salt)
	key, err := x.sender.Export("nearai-e2ee-response-key-v4"+suffix, 32)
	if err != nil {
		return nil, err
	}
	iv, err := x.sender.Export("nearai-e2ee-response-nonce-v4"+suffix, 12)
	if err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint64(iv[4:], binary.BigEndian.Uint64(iv[4:])^seq)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	aad := bytes.Join([][]byte{append([]byte(e2eeV4ResponseDomain), x.pin...), x.id[:], x.salt, []byte(x.path), {pqFlag(x.stream)}, {kind}, binary.BigEndian.AppendUint64(nil, seq)}, []byte{0})
	frame, err := gcm.Open(nil, iv, blob[16:], append(aad, pqFlag(kind != 2)))
	if err != nil {
		return nil, invalidCiphertext()
	}
	value, err := decodeV4ResponseFrame(frame)
	if err != nil || !utf8.Valid(value) || !json.Valid(value) || !bytes.HasPrefix(bytes.TrimSpace(value), []byte("{")) {
		return nil, invalidCiphertext()
	}
	if x.stream {
		if err := x.checkStreamID(value, outer, kind); err != nil {
			return nil, err
		}
	} else if id, ok := outer["id"].(string); ok {
		var inner struct{ ID *string }
		if json.Unmarshal(value, &inner) != nil || inner.ID == nil || *inner.ID != id {
			return nil, invalidCiphertext()
		}
	}
	return value, nil
}

func (x *pqExchange) checkStreamID(value []byte, outer map[string]any, kind byte) error {
	expected := x.streamID
	if kind == 2 {
		var event struct{ ID string }
		if json.Unmarshal(value, &event) != nil {
			return invalidCiphertext()
		}
		expected = event.ID
		if strings.TrimSpace(expected) != "" {
			if x.streamID != "" && x.streamID != expected {
				return invalidCiphertext()
			}
			x.streamID = expected
		}
	}
	if id, ok := outer["id"].(string); ok && id != expected {
		return invalidCiphertext()
	}
	return nil
}

func pqStreamData(record []byte) (string, error) {
	data, event := sseData(record)
	if event == "error" {
		return "", invalidCiphertext()
	}
	return data, nil
}

func (x *pqExchange) decode(wire io.Reader, onEvent func(json.RawMessage) error) ([]json.RawMessage, error) {
	if !x.stream {
		data, err := pqRead(wire, 64<<20)
		if err != nil {
			return nil, err
		}
		value, err := x.open(data, 1, 0)
		if err != nil {
			return nil, err
		}
		return []json.RawMessage{value}, nil
	}
	reader := sseReader{reader: bufio.NewReader(wire)}

	var seq uint64
	ended, done := false, false
	for {
		record, err := reader.record()
		if err == io.EOF {
			break
		}
		if err != nil || !completeSSERecord(record) {
			return nil, invalidCiphertext()
		}
		data, err := pqStreamData(record)
		if err != nil {
			return nil, err
		}
		if !sseHasDataLine(record) {
			continue
		}
		if done {
			return nil, invalidCiphertext()
		}
		if ended {
			if data != "[DONE]" {
				return nil, invalidCiphertext()
			}
			done = true
			continue
		}

		var envelope map[string]json.RawMessage
		if json.Unmarshal([]byte(data), &envelope) != nil {
			return nil, invalidCiphertext()
		}
		if _, ok := envelope["encrypted_abort"]; ok {
			terminal, e := x.open([]byte(data), 4, seq)
			var abort struct {
				Count *uint64 `json:"chunk_count"`
				Error map[string]any
			}
			if e != nil || json.Unmarshal(terminal, &abort) != nil || abort.Count == nil || *abort.Count != seq || abort.Error == nil {
				return nil, invalidCiphertext()
			}
			return nil, failure("api.stream_aborted", nil)
		}
		if _, ok := envelope["encrypted_end"]; ok {
			terminal, err := x.open([]byte(data), 3, seq)

			var end map[string]*uint64
			if err != nil || json.Unmarshal(terminal, &end) != nil || len(end) != 1 || end["chunk_count"] == nil || *end["chunk_count"] != seq {
				return nil, invalidCiphertext()
			}
			ended = true
			continue
		}
		event, err := x.open([]byte(data), 2, seq)
		if err != nil {
			return nil, err
		}
		seq++
		if onEvent != nil {
			if err := onEvent(bytes.Clone(event)); err != nil {
				return nil, err
			}
		}
	}
	if !done || seq == 0 {
		return nil, invalidCiphertext()
	}
	return nil, nil
}

func (c *pqClient) transport(httpClient *http.Client) *pqClient {
	return &pqClient{HTTP: httpClient, BaseURL: c.BaseURL, APIKey: c.APIKey, Algorithm: c.Algorithm, headers: c.headers}
}

type pqCallbacks struct {
	checkMeasurements func(VerifiedAttestation, bool) error
	headers           http.Header
	register          func(string, responseRecord) error
	reserve           func(string) (func(), error)
}

func (c *pqClient) retired(encryption, signing []byte) bool {
	current := c.evidence.Load()
	return current != nil && len(current.retired) > 0 && slices.Contains(current.retired, sha512.Sum512(bytes.Join([][]byte{encryption, signing}, nil)))
}

func (c *pqClient) retire(encryption, signing []byte) {
	key := sha512.Sum512(bytes.Join([][]byte{encryption, signing}, nil))
	for {
		current := c.evidence.Load()
		if current == nil || slices.Contains(current.retired, key) {
			return
		}
		next := *current
		next.retired = append(slices.Clone(current.retired), key)
		next.candidates = slices.DeleteFunc(slices.Clone(current.candidates), func(item pqCandidate) bool {
			return bytes.Equal(item.encryption, encryption) && bytes.Equal(item.signing, signing)
		})
		if c.evidence.CompareAndSwap(current, &next) {
			return
		}
	}
}

func newPQExchange(path string, raw []byte) (*pqExchange, error) {
	if !utf8.Valid(raw) {
		return nil, invalidCiphertext()
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || string(fields["stream"]) == "null" {
		return nil, invalidCiphertext()
	}
	var input struct {
		Model  string `json:"model"`
		Stream *bool  `json:"stream"`
	}
	if json.Unmarshal(raw, &input) != nil || strings.TrimSpace(input.Model) == "" || input.Stream != nil && !e2eeV4SupportsStream(path) {
		return nil, invalidCiphertext()
	}

	return &pqExchange{path: path, model: input.Model, stream: input.Stream != nil && *input.Stream}, nil
}

func (c *pqClient) exchange(ctx context.Context, path string, raw json.RawMessage, httpClient *http.Client, callbacks *pqCallbacks) (*http.Response, error) {
	if c.VerifyQuote != nil && c.VerifyQuoteWithChallenge != nil {
		return nil, invalidCiphertext()
	}
	endpoint, err := resolveV4EndpointPath(path)
	if err != nil || endpoint != path || c.HTTP == nil {
		return nil, invalidCiphertext()
	}
	if c.Algorithm != "ml-dsa-65" && c.Algorithm != "ml-dsa-87" {
		return nil, invalidCiphertext()
	}
	x, err := newPQExchange(path, raw)
	if err != nil {
		return nil, err
	}
	owner := c
	c = owner.transport(httpClient)

	encryption, signing, err := owner.attest(ctx, x, c)
	if err != nil {
		return nil, err
	}
	if callbacks != nil && callbacks.checkMeasurements != nil {
		if err := callbacks.checkMeasurements(x.verified, x.cached); err != nil {
			return nil, err
		}
	}
	body, err := x.seal(raw, encryption)
	if err != nil {
		return nil, err
	}

	if owner.retired(encryption, signing) {
		return nil, failure("api.stale_model_key", nil)
	}
	if callbacks == nil {
		callbacks = &pqCallbacks{}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	resp, err := c.send(ctx, path, body, hex.EncodeToString(x.pin), callbacks.headers)
	if err != nil {
		var pq *Error
		if errors.As(err, &pq) && (pq.Details["providerErrorCode"] == staleModelKeyCode || pq.Details["providerErrorCode"] == "ephemeral_replica_unavailable") {
			owner.retire(encryption, signing)
		}
		return nil, err
	}
	decrypted := pqResponseStream(resp.Body, func(wire io.Reader, writer io.Writer) error {
		return c.decodeBody(wire, writer, x, body, signing, callbacks)
	})
	headers := http.Header{}
	headers.Set("Content-Type", "application/json")
	if x.stream {
		headers.Set("Content-Type", "text/event-stream")
	}
	if status := resp.Header.Get("X-Receipt-Status"); status != "" {
		headers.Set("X-Receipt-Status", status)
	}
	return &http.Response{StatusCode: resp.StatusCode, Status: resp.Status, Header: headers, ContentLength: -1, Body: decrypted}, nil
}

func pqResponseStream(wire io.ReadCloser, decode func(io.Reader, io.Writer) error) io.ReadCloser {
	reader, writer := io.Pipe()
	closeWire := sync.OnceValue(wire.Close)
	go func() {
		defer closeWire()
		_ = writer.CloseWithError(decode(wire, writer))
	}()
	return &pqBody{reader, closeWire}
}

type pqBody struct {
	*io.PipeReader
	closeWire func() error
}

func (r *pqBody) Close() error {
	_ = r.PipeReader.Close()
	return r.closeWire()
}

func (c *pqClient) decodeBody(wire io.Reader, out io.Writer, x *pqExchange, body, signing []byte, callbacks *pqCallbacks) error {
	var release func()
	defer func() {
		if release != nil {
			release()
		}
	}()
	reserve := func(id string) error {
		if id == "" || release != nil || callbacks.reserve == nil {
			return nil
		}
		if !pqLookupID.MatchString(id) || id == "." || id == ".." {
			return invalidCiphertext()
		}
		var err error
		release, err = callbacks.reserve(id)
		return err
	}
	hash := sha512.New()
	limited := &io.LimitedReader{R: wire, N: (64 << 20) + 1}
	values, err := x.decode(io.TeeReader(limited, hash), func(event json.RawMessage) error {
		if err := reserve(x.streamID); err != nil {
			return err
		}
		_, err := fmt.Fprintf(out, "data: %s\n\n", event)
		return err
	})
	if err != nil {
		return err
	}
	if limited.N == 0 {
		return invalidCiphertext()
	}
	id := x.streamID
	if x.path == "/v1/"+embeddingsPath || x.path == "/v1/"+imageGenerationPath {
		id, err = responseReceiptID(strings.TrimPrefix(x.path, "/v1/"), values[0], nil)
		if err != nil {
			return err
		}
	} else if !x.stream {
		var response struct{ ID string }
		if json.Unmarshal(values[0], &response) != nil {
			return invalidCiphertext()
		}
		id = response.ID
	}
	if id != "" && (!pqLookupID.MatchString(id) || id == "." || id == "..") {
		return invalidCiphertext()
	}
	path := x.path
	record := &pqRecord{ID: id, Algorithm: c.Algorithm, PublicKey: hex.EncodeToString(signing), Address: pqDigest(signing)}
	if err := record.setTranscript(hex.EncodeToString(x.pin), x.id[:], path, x.model, x.stream, body, hex.EncodeToString(hash.Sum(nil))); err != nil {
		return err
	}

	if id != "" && callbacks.register != nil {
		if err := reserve(id); err != nil {
			return err
		}
		evidence := x.verified
		r := responseRecord{verifyReceipt: func(ctx context.Context) (VerifiedCompletionResult, error) {
			return c.lookupReceipt(ctx, record, evidence)
		}}
		if err := callbacks.register(id, r); err != nil {
			return err
		}
	}
	if x.stream {
		_, err = io.WriteString(out, "data: [DONE]\n\n")
	} else {
		_, err = out.Write(values[0])
	}
	return err
}

func (c *pqClient) lookupReceipt(ctx context.Context, record *pqRecord, evidence VerifiedAttestation) (VerifiedCompletionResult, error) {
	id := record.ID
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return VerifiedCompletionResult{}, ctx.Err()
			case <-time.After(time.Duration(attempt) * 50 * time.Millisecond):
			}
		}
		data, retry, e := c.get(ctx, "/v1/signature/"+id+"?signing_algo="+c.Algorithm)
		if e != nil {
			var apiErr *Error
			if errors.As(e, &apiErr) && !apiErr.Retryable {
				return VerifiedCompletionResult{}, e
			}
			if !retry {
				break
			}
			continue
		}
		if unavailableReceipt(data) {
			if !retry {
				break
			}
			continue
		}
		if record.Verify(data) != nil {
			return VerifiedCompletionResult{}, failure("signature.invalid", nil)
		}
		var receipt struct {
			Signature string
			Kind      string `json:"signature_kind"`
		}
		if json.Unmarshal(data, &receipt) != nil || receipt.Kind != "provider_tee" {
			return VerifiedCompletionResult{}, failure("signature.invalid", nil)
		}
		return VerifiedCompletionResult{
			ID: id, CompletionID: id, SignatureKind: "provider_tee",
			Signature:   CompletionSignature{Kind: "provider_tee", SignedText: record.Text, Signature: receipt.Signature, Signer: evidence.Signer},
			Attestation: &evidence, Attestations: []VerifiedAttestation{evidence},
		}, nil
	}
	return VerifiedCompletionResult{}, failure("api.completion_signature_unavailable", nil)
}

func pqJSON(value any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func (r *pqRecord) setTranscript(pin string, id []byte, path, model string, stream bool, body []byte, responseHash string) error {
	text, err := pqJSON([]any{"nearai-e2ee-receipt-v1", r.Algorithm, r.Address, pin[2:], hex.EncodeToString(id), path, model, stream, "success", pqDigest(body), responseHash})
	if err != nil {
		return err
	}
	r.Text = string(text)
	return nil
}

// Verify checks a later receipt against the locally saved transcript.
func (r *pqRecord) Verify(data json.RawMessage) error {
	var receipt struct {
		Algorithm       string          `json:"signing_algo"`
		Address         string          `json:"signing_address"`
		Kind            json.RawMessage `json:"signature_kind"`
		Text, Signature string
	}
	if json.Unmarshal(data, &receipt) != nil || receipt.Algorithm != r.Algorithm || receipt.Address != r.Address || receipt.Text != r.Text ||
		receipt.Kind != nil && string(receipt.Kind) != "\"provider_tee\"" {
		return invalidCiphertext()
	}
	return r.verifySignature(receipt.Signature)
}

func (r *pqRecord) verifySignature(value string) error {
	signing, err := hex.DecodeString(r.PublicKey)
	if err != nil {
		return failure("signature.invalid", err)
	}
	public, err := signingPublicKey(SigningIdentity{SigningAlgo(r.Algorithm), r.Address}, signing)
	if err != nil {
		return failure("signature.invalid", err)
	}
	signature, err := hex.DecodeString(value)
	if err != nil || mldsa.Verify(public, []byte(r.Text), signature, nil) != nil {
		return failure("signature.invalid", err)
	}
	return nil
}

func unavailableReceipt(data []byte) bool {
	var fields map[string]any
	if json.Unmarshal(data, &fields) != nil {
		return false
	}
	for _, key := range []string{"signature", "signing_algo", "text", "signature_kind", "signing_address"} {
		if _, present := fields[key]; present {
			return false
		}
	}
	_, code := fields["error_code"].(string)
	_, message := fields["message"].(string)
	return fields["status"] == "unavailable" || code && message
}

func transientReceiptStatus(status int) bool {
	switch status {
	case 404, 408, 429, 500, 502, 503, 504:
		return true
	}
	return false
}
