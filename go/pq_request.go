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
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// pqClient verifies the model quote and receipt. Set one verifier only when
// replacing the built-in attestation policy. Keep client options immutable.
type pqClient struct {
	headers http.Header
	options InferenceOptions
	// A nil TTL uses one hour. Zero disables caching.
	AttestationCacheTTL *time.Duration
	evidence            atomic.Pointer[pqEvidence]
	HTTP                *http.Client
	BaseURL             string
	APIKey              string
	Algorithm           string
	TLSFingerprint      []byte
	VerifyQuote         func(context.Context, json.RawMessage) ([]byte, error)
	// VerifyQuoteWithChallenge receives independent copies of the report and the original challenge.
	VerifyQuoteWithChallenge func(context.Context, json.RawMessage, []byte) ([]byte, error)
}

var errPQ = errors.New("invalid PQ v4 binding, response or receipt")
var pqLookupID = regexp.MustCompile("^[-A-Za-z0-9_.:]{1,255}$")

func pqDigest(b []byte) string {
	sum := sha512.Sum512(b)
	return hex.EncodeToString(sum[:])
}

// PQError includes a verification record when the receipt is unavailable.
type PQError struct {
	cause  error
	Code   string
	Status int
	Record *PQRecord
}

func (e *PQError) Unwrap() error { return e.cause }

func (e *PQError) Error() string { return fmt.Sprintf("PQ %s (HTTP %d)", e.Code, e.Status) }

type PQRecord struct {
	ID, Algorithm, Address, PublicKey, Text string
}

const maxPQClients = 32

type pqClientKey struct{ algorithm, model string }

func (c *inferenceClient) modelTransport(ctx context.Context, model string, refresh bool) (*session, *pqClient, pqClientKey, error) {
	key := pqClientKey{string(c.modelProfile), model}
	if model == "" {
		return nil, nil, key, errPQ
	}
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return nil, nil, key, failure("api.client_closed", nil)
	}

	gateway, _, err := c.verifiedGateway(ctx)
	if err != nil {
		return nil, nil, key, err
	}
	c.mu.Lock()
	client := c.pqClients[key]
	if refresh {
		delete(c.pqClients, key)
		client = nil
	}
	c.mu.Unlock()
	if client == nil {
		client = &pqClient{
			Algorithm: key.algorithm, AttestationCacheTTL: &c.attestationTTL,
			BaseURL: c.api.base.Scheme + "://" + c.api.base.Host,
			HTTP:    c.api.http, headers: c.api.headers, options: c.options,
		}
	}
	return gateway, client, key, nil
}

func (c *inferenceClient) verifyPQ(ctx context.Context, model string, refresh bool) (AttestationVerificationResult, error) {
	gateway, client, key, err := c.modelTransport(ctx, model, refresh)
	if err != nil {
		return AttestationVerificationResult{}, err
	}
	x := pqExchange{model: model}
	_, _, err = client.attest(ctx, &x, client.transport(gateway.api.http))
	if err != nil {
		return AttestationVerificationResult{}, err
	}
	c.cachePQClient(key, client)
	gateway.result.Models = []VerifiedAttestation{x.verified}
	gateway.result.VerifiedAt = time.Now()
	return cloneResult(gateway.result), nil
}

func (c *inferenceClient) sendPQ(ctx context.Context, path, model string, body []byte, generation uint64) (*http.Response, error) {
	gateway, client, key, err := c.modelTransport(ctx, model, false)
	if err != nil {
		return nil, err
	}

	register := func(id string, receipt responseRecord) error {
		return c.storeResponse(id, generation, receipt)
	}
	response, err := client.exchange(ctx, path, body, gateway.api.http, register)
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
	if c.closed || c.pqClients[key] != nil {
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
}

func (c *pqClient) send(ctx context.Context, path string, body []byte, pin string) (*http.Response, error) {
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bytes.NewReader(body))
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
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Encryption-Version", "4")
		req.Header.Set("X-Signing-Algo", c.Algorithm)
		req.Header.Set("X-Key-Mode", "ephemeral")
		req.Header.Set("X-No-Aliasing", "true")
		req.Header.Set("X-Model-Pub-Key", pin)
	}
	client := *c.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		defer resp.Body.Close()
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
		return nil, &PQError{Code: code, Status: resp.StatusCode}
	}
	return resp, nil
}

func (c *pqClient) get(ctx context.Context, url string) ([]byte, error) {
	resp, err := c.send(ctx, url, nil, "")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return pqRead(resp.Body, 8<<20)
}

func pqRead(r io.Reader, max int64) ([]byte, error) {
	data, e := io.ReadAll(io.LimitReader(r, max+1))
	if int64(len(data)) > max {
		return nil, errPQ
	}
	return data, e
}

type pqExchange struct {
	verified    VerifiedAttestation
	evidence    *pqEvidence
	path, model string
	stream      bool
	streamID    string
	id          [16]byte
	pin         []byte
	sender      *hpke.Sender
	salt        []byte
}

type pqEvidence struct {
	retired                     [][64]byte
	verified                    VerifiedAttestation
	encryption, signing, pin    []byte
	base, model, algorithm, tls string
	started                     time.Time
	nonce, body                 []byte
}

func (c *pqClient) attest(ctx context.Context, x *pqExchange, transport *pqClient) ([]byte, []byte, error) {
	ttl := time.Hour
	if c.AttestationCacheTTL != nil {
		ttl = *c.AttestationCacheTTL
	}
	cached := c.evidence.Load()
	if cached != nil && cached.base == c.BaseURL && cached.model == x.model && cached.algorithm == c.Algorithm &&
		cached.tls == string(c.TLSFingerprint) && time.Since(cached.started) < ttl {
		encryption, signing, err := c.selectCandidate(ctx, x, cached, cached, ttl)
		if err == nil || len(cached.retired) == 0 || ctx.Err() != nil {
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
	if c.TLSFingerprint != nil {
		query.Set("include_tls_fingerprint", "true")
	}

	body, err := transport.get(ctx, "/v1/attestation/report?"+query.Encode())
	if err != nil {
		return nil, nil, err
	}
	entry := &pqEvidence{
		base: c.BaseURL, model: x.model, algorithm: c.Algorithm, tls: string(c.TLSFingerprint),
		started: started, nonce: nonce, body: body,
	}
	return c.selectCandidate(ctx, x, entry, cached, ttl)
}

func (c *pqClient) selectCandidate(ctx context.Context, x *pqExchange, entry, cached *pqEvidence, ttl time.Duration) ([]byte, []byte, error) {
	x.evidence = entry
	if !c.customVerifier() && entry.pin != nil {
		x.pin = entry.pin
		x.verified = entry.verified
		return entry.encryption, entry.signing, nil
	}
	var wrapper struct {
		Reports []json.RawMessage `json:"model_attestations"`
		All     []json.RawMessage `json:"all_attestations"`
	}
	if json.Unmarshal(entry.body, &wrapper) != nil {
		return nil, nil, errPQ
	}
	candidates := wrapper.Reports
	if wrapper.All != nil {
		var report map[string]any
		if json.Unmarshal(entry.body, &report) != nil {
			return nil, nil, errPQ
		}
		for _, field := range []string{"all_attestations", "compose_manager_attestation", "ohttp_key_config", "ohttp_attestation"} {
			delete(report, field)
		}
		found := false
		for _, item := range wrapper.All {
			var candidate map[string]any
			if json.Unmarshal(item, &candidate) == nil && reflect.DeepEqual(report, candidate) {
				found = true
				break
			}
		}
		if !found {
			return nil, nil, errPQ
		}
	}
	if candidates == nil {
		candidates = []json.RawMessage{entry.body}
	}
	var last error = errPQ
	for _, report := range candidates {
		encryption, signing, err := c.selectKeys(ctx, x, entry, report)
		if err != nil {
			last = err
			continue
		}
		if ttl > 0 && (entry != cached || !c.customVerifier()) {
			next := *entry
			if !c.customVerifier() {
				next.verified = x.verified
				next.encryption, next.signing, next.pin = encryption, signing, x.pin
			}
			if c.evidence.CompareAndSwap(cached, &next) {
				x.evidence = &next
			}
		}
		return encryption, signing, nil
	}
	return nil, nil, &PQError{Code: "binding_failed", cause: last}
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
	o := c.options.modelOptions(x.model)
	var q QuoteVerificationResult
	var deployment MeasuredDeployment
	if a.DstackAttestation != "" {
		q, deployment.RuntimeMeasurements, err = verifyModelHardware(ctx, a, o)
		deployment.AppCompose = a.AppCompose
	} else {
		q, err = verifyQuote(ctx, a.IntelQuote, o)
		if err == nil {
			deployment, err = verifyDstackDeployment(a, q)
		}
	}
	if err != nil {
		return nil, err
	}
	if err := verifyReportDataClaim(a.ReportedQuoteData, q.ReportData); err != nil {
		return nil, err
	}

	v := VerifiedAttestation{
		Report: a, Signer: a.Signer, TCBStatus: q.TCBStatus, AdvisoryIDs: q.AdvisoryIDs,
		Deployment: deployment, SigningPublicKey: a.SigningPublicKey, ModelName: x.model, InstanceID: a.InstanceID,
	}
	if a.ComposeManagerAttestation != nil {
		v.Deployment.ComposeManager, err = verifyComposeManager(ctx, *a.ComposeManagerAttestation, a.AppCompose, hex.EncodeToString(nonce), o)
		if err != nil {
			return nil, err
		}
	}
	v.DeploymentProvenance, err = runDeploymentVerifier(ctx, v.Deployment, o.DeploymentVerifier)
	if err != nil {
		return nil, err
	}
	x.verified, err = verifyModelEvidence(ctx, a, ClientBinding{Nonce: hex.EncodeToString(nonce)}, o, v, nil)
	if err != nil {
		return nil, err
	}
	return q.ReportData, nil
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
		return nil, nil, errPQ
	}
	encryption, err := hex.DecodeString(keys.Encryption)
	if err != nil {
		return nil, nil, errPQ
	}
	signing, err := hex.DecodeString(keys.Signing)
	if err != nil || pqDigest(signing) != keys.Address {
		return nil, nil, errPQ
	}
	if len(entry.retired) > 0 && slices.Contains(entry.retired, sha512.Sum512(bytes.Join([][]byte{encryption, signing}, nil))) {
		return nil, nil, errPQ
	}
	data, err := c.authenticate(ctx, report, x, entry.nonce)
	if err != nil {
		return nil, nil, err
	}
	pin, err := VerifyPQModelBinding(c.Algorithm, x.model, encryption, signing, entry.nonce, c.TLSFingerprint, data)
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
		return nil, errPQ
	}
	if id, ok := outer["id"].(string); x.stream && ok && strings.TrimSpace(id) == "" {
		delete(outer, "id")
	}
	if validateV4OuterEnvelope(outer, field) != nil {
		return nil, errPQ
	}
	encoded, _ := outer[field].(string)
	blob, err := hex.DecodeString(encoded)
	if err != nil || len(blob) < 32 || seq >= 1<<32-1 {
		return nil, errPQ
	}
	if x.salt != nil && !bytes.Equal(x.salt, blob[:16]) {
		return nil, errPQ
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
		return nil, errPQ
	}
	value, err := decodeV4ResponseFrame(frame)
	if err != nil || !utf8.Valid(value) || !json.Valid(value) || !bytes.HasPrefix(bytes.TrimSpace(value), []byte("{")) {
		return nil, errPQ
	}
	if x.stream {
		if err := x.checkStreamID(value, outer, kind); err != nil {
			return nil, err
		}
	}
	return value, nil
}

func (x *pqExchange) checkStreamID(value []byte, outer map[string]any, kind byte) error {
	expected := x.streamID
	if kind == 2 {
		var event struct{ ID string }
		if json.Unmarshal(value, &event) != nil {
			return errPQ
		}
		expected = event.ID
		if strings.TrimSpace(expected) != "" {
			if x.streamID != "" && x.streamID != expected {
				return errPQ
			}
			x.streamID = expected
		}
	}
	if id, ok := outer["id"].(string); ok && id != expected {
		return errPQ
	}
	return nil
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
			return nil, errPQ
		}
		data, _ := sseData(record)
		if !sseHasDataLine(record) {
			continue
		}
		if done {
			return nil, errPQ
		}
		if ended {
			if data != "[DONE]" {
				return nil, errPQ
			}
			done = true
			continue
		}

		var envelope map[string]json.RawMessage
		if json.Unmarshal([]byte(data), &envelope) != nil {
			return nil, errPQ
		}
		if _, ok := envelope["encrypted_abort"]; ok {
			terminal, e := x.open([]byte(data), 4, seq)
			var abort struct {
				Count *uint64 `json:"chunk_count"`
				Error map[string]any
			}
			if e != nil || json.Unmarshal(terminal, &abort) != nil || abort.Count == nil || *abort.Count != seq || abort.Error == nil {
				return nil, errPQ
			}
			return nil, &PQError{Code: "stream_aborted"}
		}
		if _, ok := envelope["encrypted_end"]; ok {
			terminal, err := x.open([]byte(data), 3, seq)

			var end map[string]*uint64
			if err != nil || json.Unmarshal(terminal, &end) != nil || len(end) != 1 || end["chunk_count"] == nil || *end["chunk_count"] != seq {
				return nil, errPQ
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
		return nil, errPQ
	}
	return nil, nil
}

func (c *pqClient) transport(httpClient *http.Client) *pqClient {
	return &pqClient{HTTP: httpClient, BaseURL: c.BaseURL, APIKey: c.APIKey, Algorithm: c.Algorithm, headers: c.headers}
}

func (c *pqClient) exchange(ctx context.Context, path string, raw json.RawMessage, httpClient *http.Client, register func(string, responseRecord) error) (*http.Response, error) {
	if c.VerifyQuote != nil && c.VerifyQuoteWithChallenge != nil {
		return nil, errPQ
	}
	endpoint, err := resolveV4EndpointPath(path)
	if err != nil || endpoint != path || c.HTTP == nil || !utf8.Valid(raw) {
		return nil, errPQ
	}
	if c.Algorithm != "ml-dsa-65" && c.Algorithm != "ml-dsa-87" {
		return nil, errPQ
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || string(fields["stream"]) == "null" {
		return nil, errPQ
	}
	var input struct {
		Model  string `json:"model"`
		Stream *bool  `json:"stream"`
	}
	if json.Unmarshal(raw, &input) != nil || input.Model == "" || input.Stream != nil && !e2eeV4SupportsStream(path) {
		return nil, errPQ
	}

	x := pqExchange{path: path, model: input.Model, stream: input.Stream != nil && *input.Stream}
	owner := c
	if c.TLSFingerprint != nil {
		base, ok := c.HTTP.Transport.(*http.Transport)
		if !strings.HasPrefix(c.BaseURL, "https://") || (!ok && c.HTTP.Transport != nil) {
			return nil, errPQ
		}
		pinned, e := NewPinnedTransport(base, hex.EncodeToString(c.TLSFingerprint))
		if e != nil {
			return nil, e
		}
		defer pinned.CloseIdleConnections()
		client := *c.HTTP
		client.Transport = pinned
		httpClient = &client
	}
	c = owner.transport(httpClient)

	encryption, signing, err := owner.attest(ctx, &x, c)
	if err != nil {
		return nil, err
	}
	body, err := x.seal(raw, encryption)
	if err != nil {
		return nil, err
	}

	resp, err := c.send(ctx, path, body, hex.EncodeToString(x.pin))
	if err != nil {
		var pq *PQError
		if errors.As(err, &pq) && (pq.Code == staleModelKeyCode || pq.Code == "ephemeral_replica_unavailable") {
			next := *x.evidence
			next.pin, next.encryption, next.signing = nil, nil, nil
			next.verified = VerifiedAttestation{}
			key := sha512.Sum512(bytes.Join([][]byte{encryption, signing}, nil))
			next.retired = append(slices.Clone(next.retired), key)
			owner.evidence.CompareAndSwap(x.evidence, &next)
		}
		return nil, err
	}
	reader, writer := io.Pipe()
	wire := resp.Body
	go func() {
		defer wire.Close()
		err := c.decodeBody(wire, writer, &x, body, signing, register)
		_ = writer.CloseWithError(err)
	}()
	headers := http.Header{}
	headers.Set("Content-Type", "application/json")
	if x.stream {
		headers.Set("Content-Type", "text/event-stream")
	}
	if status := resp.Header.Get("X-Receipt-Status"); status != "" {
		headers.Set("X-Receipt-Status", status)
	}
	return &http.Response{StatusCode: resp.StatusCode, Status: resp.Status, Header: headers, ContentLength: -1, Body: &pqBody{reader, wire}}, nil
}

type pqBody struct {
	*io.PipeReader
	wire io.Closer
}

func (r *pqBody) Close() error {
	_ = r.PipeReader.Close()
	return r.wire.Close()
}

func (c *pqClient) decodeBody(wire io.Reader, out io.Writer, x *pqExchange, body, signing []byte, register func(string, responseRecord) error) error {
	hash := sha512.New()
	limited := &io.LimitedReader{R: wire, N: (64 << 20) + 1}
	values, err := x.decode(io.TeeReader(limited, hash), func(event json.RawMessage) error {
		_, err := fmt.Fprintf(out, "data: %s\n\n", event)
		return err
	})
	if err != nil {
		return err
	}
	if limited.N == 0 {
		return errPQ
	}
	id := x.streamID
	if !x.stream {
		var response struct{ ID string }
		if json.Unmarshal(values[0], &response) != nil {
			return errPQ
		}
		id = response.ID
	}
	if id != "" && (!pqLookupID.MatchString(id) || id == "." || id == "..") {
		return errPQ
	}
	path := x.path
	record := &PQRecord{ID: id, Algorithm: c.Algorithm, PublicKey: hex.EncodeToString(signing), Address: pqDigest(signing)}
	text, err := pqJSON([]any{"nearai-e2ee-receipt-v1", c.Algorithm, record.Address, hex.EncodeToString(x.pin[1:]), hex.EncodeToString(x.id[:]), path, x.model, x.stream, "success", pqDigest(body), hex.EncodeToString(hash.Sum(nil))})
	if err != nil {
		return err
	}
	record.Text = string(text)

	if id != "" {
		evidence := x.verified
		r := responseRecord{verifyReceipt: func(ctx context.Context) (VerifiedCompletionResult, error) {
			return c.lookupReceipt(ctx, record, evidence)
		}}
		if err := register(id, r); err != nil {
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

func (c *pqClient) lookupReceipt(ctx context.Context, record *PQRecord, evidence VerifiedAttestation) (VerifiedCompletionResult, error) {
	id := record.ID
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return VerifiedCompletionResult{}, ctx.Err()
			case <-time.After(time.Duration(attempt) * 50 * time.Millisecond):
			}
		}
		data, e := c.get(ctx, "/v1/signature/"+id+"?signing_algo="+c.Algorithm)
		if e != nil {
			var pq *PQError
			if errors.As(e, &pq) && !transientReceiptStatus(pq.Status) {
				break
			}
			continue
		}
		if unavailableReceipt(data) {
			continue
		}
		if record.Verify(data) != nil {
			return VerifiedCompletionResult{}, &PQError{Code: "invalid_receipt"}
		}
		var receipt struct {
			Signature string
			Kind      string `json:"signature_kind"`
		}
		if json.Unmarshal(data, &receipt) != nil || receipt.Kind != "provider_tee" {
			return VerifiedCompletionResult{}, &PQError{Code: "invalid_receipt"}
		}
		return VerifiedCompletionResult{
			ID: id, CompletionID: id, SignatureKind: "provider_tee",
			Signature:   CompletionSignature{Kind: "provider_tee", SignedText: record.Text, Signature: receipt.Signature, Signer: evidence.Signer},
			Attestation: &evidence, Attestations: []VerifiedAttestation{evidence},
		}, nil
	}
	copyRecord := *record
	return VerifiedCompletionResult{}, &PQError{Code: "receipt_unavailable", Record: &copyRecord}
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

// Verify checks a later receipt against the locally saved transcript.
func (r *PQRecord) Verify(data json.RawMessage) error {
	var receipt struct {
		Algorithm       string          `json:"signing_algo"`
		Address         string          `json:"signing_address"`
		Kind            json.RawMessage `json:"signature_kind"`
		Text, Signature string
	}
	if json.Unmarshal(data, &receipt) != nil || receipt.Algorithm != r.Algorithm || receipt.Address != r.Address || receipt.Text != r.Text ||
		receipt.Kind != nil && string(receipt.Kind) != "\"provider_tee\"" {
		return errPQ
	}
	signing, err := hex.DecodeString(r.PublicKey)
	if err != nil || pqDigest(signing) != r.Address {
		return errPQ
	}
	params := mldsa.MLDSA65()
	if r.Algorithm == "ml-dsa-87" {
		params = mldsa.MLDSA87()
	} else if r.Algorithm != "ml-dsa-65" {
		return errPQ
	}
	public, err := mldsa.NewPublicKey(params, signing)
	if err != nil {
		return errPQ
	}
	signature, err := hex.DecodeString(receipt.Signature)
	if err != nil || mldsa.Verify(public, []byte(r.Text), signature, nil) != nil {
		return errPQ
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
