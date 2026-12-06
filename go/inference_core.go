package nearai

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

type session struct {
	gateway    VerifiedGatewayAttestation
	models     []VerifiedModelAttestation
	verifiedAt time.Time
	selected   *VerifiedModelAttestation
	api        *AttestationClient
	transport  http.RoundTripper
	expires    time.Time
}
type responseRecord struct {
	request, response []byte
	session           *session
	expires           time.Time
	verifying         *pendingVerification[VerifiedCompletionResult]
	gatewayOnly       bool
}
type pendingVerification[T any] struct {
	done    chan struct{}
	value   T
	err     error
	waiters int
	cancel  context.CancelFunc
}

func startVerification[T any](c *InferenceClient, verify func(context.Context) (T, error), complete func(T, error)) *pendingVerification[T] {
	ctx, cancel := context.WithCancel(c.ctx)
	p := &pendingVerification[T]{done: make(chan struct{}), cancel: cancel}
	c.wg.Go(func() {
		defer cancel()
		value, err := verify(ctx)
		c.mu.Lock()
		defer c.mu.Unlock()
		// An abandoned lookup may already have been replaced by a retry.
		if p.waiters > 0 {
			complete(value, err)
		}
		p.value, p.err = value, err
		p.cancel = nil
		close(p.done)
	})
	return p
}

func (p *pendingVerification[T]) wait(ctx context.Context, c *InferenceClient, removePending func()) (T, error) {
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		p.waiters--
		if p.waiters == 0 && p.cancel != nil {
			p.cancel()
			removePending()
		}
	}()
	var zero T
	select {
	case <-ctx.Done():
		return zero, ctx.Err()
	case <-c.ctx.Done():
		return zero, failure("api.client_closed", nil)
	case <-p.done:
		return p.value, p.err
	}
}

// InferenceClient verifies Gateway inference and manages response verification.
type InferenceClient struct {
	options                     InferenceOptions
	api                         *AttestationClient
	ctx                         context.Context
	cancel                      context.CancelFunc
	mu                          sync.Mutex
	sessions                    map[string]*session
	pending                     map[string]*pendingVerification[*session]
	responses                   map[string]*responseRecord
	responseGeneration          uint64
	transports                  map[string]*http.Transport
	wg                          sync.WaitGroup
	closed                      bool
	attestationTTL, responseTTL time.Duration
}

func NewInferenceClient(o InferenceOptions) (*InferenceClient, error) {
	if o.SigningAlgo == "" {
		o.SigningAlgo = Ed25519
	}
	if (o.SigningAlgo != Ed25519 && o.SigningAlgo != ECDSA) || (o.OHTTP && o.SigningAlgo != Ed25519) {
		return nil, failure("api.invalid_input", nil)
	}
	if o.E2EEVersion != 0 && o.E2EEVersion != E2EEVersion3 && o.E2EEVersion != E2EEVersion4 {
		return nil, failure("api.invalid_input", nil)
	}
	a, e := NewAttestationClient(o.ClientOptions)
	if e != nil {
		return nil, e
	}
	at, rt := time.Hour, time.Hour
	if o.AttestationTTL != nil {
		at = *o.AttestationTTL
	}
	if o.ResponseTTL != nil {
		rt = *o.ResponseTTL
	}
	if at < 0 || rt < 0 {
		return nil, failure("api.invalid_input", nil)
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &InferenceClient{
		options:        o,
		api:            a,
		ctx:            ctx,
		cancel:         cancel,
		sessions:       map[string]*session{},
		pending:        map[string]*pendingVerification[*session]{},
		responses:      map[string]*responseRecord{},
		transports:     map[string]*http.Transport{},
		attestationTTL: at,
		responseTTL:    rt,
	}
	// Expiry also runs while idle so sensitive retained bodies do not linger.
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				c.mu.Lock()
				c.prune(now)
				c.mu.Unlock()
			}
		}
	}()
	return c, nil
}

func (c *InferenceClient) prune(now time.Time) {
	for k, v := range c.sessions {
		if !now.Before(v.expires) {
			delete(c.sessions, k)
		}
	}
	for k, v := range c.responses {
		if !now.Before(v.expires) {
			delete(c.responses, k)
		}
	}
}

func (c *InferenceClient) BaseURL() string { return c.api.base.String() }

// ClearResponseCache clears captured response verification records.
func (c *InferenceClient) ClearResponseCache() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.responseGeneration++
	clear(c.responses)
}

func (c *InferenceClient) responseCacheGeneration() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.responseGeneration
}

func (c *InferenceClient) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.cancel()
	c.sessions = map[string]*session{}
	c.responses = map[string]*responseRecord{}
	transports := c.transports
	c.mu.Unlock()
	for _, t := range transports {
		t.CloseIdleConnections()
	}
	c.wg.Wait()
	return nil
}

func (c *InferenceClient) getSession(ctx context.Context, model string) (*session, error) {
	return c.getSessionWithOptions(ctx, model, VerifyOptions{})
}

func (c *InferenceClient) getSessionWithOptions(ctx context.Context, model string, options VerifyOptions) (*session, error) {
	key := model

	if model == "" {
		return nil, failure("api.invalid_input", nil)
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, failure("api.client_closed", nil)
	}
	if s := c.sessions[key]; !options.ForceRefresh && s != nil && time.Now().Before(s.expires) {
		c.mu.Unlock()
		return s, nil
	}
	p := c.pending[key]
	if p == nil {
		p = startVerification(c, func(ctx context.Context) (*session, error) {
			return c.createSession(ctx, model)
		}, func(s *session, err error) {
			delete(c.pending, key)
			if err == nil && !c.closed && c.attestationTTL > 0 {
				c.prune(time.Now())
				s.expires = time.Now().Add(c.attestationTTL)
				c.sessions[key] = s
			}
		})
		c.pending[key] = p
	}
	p.waiters++
	c.mu.Unlock()
	return p.wait(ctx, c, func() { delete(c.pending, key) })
}

func (c *InferenceClient) createSession(ctx context.Context, model string) (*session, error) {
	o := c.options
	s := &session{api: c.api}
	transport := c.api.http.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	s.transport = transport
	opts := o.ModelVerification
	original := opts.DeploymentVerifier
	if o.DeploymentPolicy != nil {
		opts.DeploymentVerifier = func(ctx context.Context, d MeasuredDeployment) error {
			if original != nil {
				if e := original(ctx, d); e != nil {
					return e
				}
			}
			return o.DeploymentPolicy(ctx, model, d)
		}
	}
	fetchedModelAttestations, err := c.gatewayPreflight(ctx, s, model)
	if err != nil {
		return nil, err
	}
	for _, report := range fetchedModelAttestations.Attestations {
		verified, err := VerifyModelAttestation(ctx, report, fetchedModelAttestations.ClientBinding, opts)
		if err != nil {
			return nil, err
		}
		s.models = append(s.models, verified)
		if s.selected == nil && verified.Signer.SigningAlgo == o.SigningAlgo && verified.SigningPublicKey != "" {
			selected := verified
			s.selected = &selected
		}
	}
	if len(s.models) > 0 && s.selected == nil {
		return nil, failure("e2ee.model_public_key_required", nil)
	}

	s.verifiedAt = time.Now()
	return s, nil
}

func (c *InferenceClient) pinSession(s *session, fingerprint string) error {
	base, ok := s.transport.(*http.Transport)
	if !ok {
		return detail("api.invalid_input", "reason", "TLS pinning requires *http.Transport")
	}
	key := fingerprint
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return failure("api.client_closed", nil)
	}
	pinned := c.transports[key]
	if pinned == nil {
		var err error
		pinned, err = NewPinnedTransport(base, fingerprint)
		if err != nil {
			return err
		}
		if len(c.transports) >= 16 {
			for key, old := range c.transports {
				old.CloseIdleConnections()
				delete(c.transports, key)
				break
			}
		}
		c.transports[key] = pinned
	}
	s.transport = pinned
	api := *c.api
	client := *c.api.http
	client.Transport = pinned
	api.http = &client
	s.api = &api
	return nil
}

func (c *InferenceClient) configureOHTTP(s *session, attestation *OHTTPAttestation, signer SigningIdentity) error {
	if !c.options.OHTTP {
		return nil
	}
	if attestation == nil {
		return failure("ohttp.attestation_required", nil)
	}
	config, err := VerifyOHTTPKeyConfig(*attestation, signer)
	if err != nil {
		return err
	}
	s.transport, err = NewOHTTPTransport(config, c.BaseURL(), s.transport, headerNames(c.api.headers))
	return err
}

func headerNames(h http.Header) []string {
	out := make([]string, 0, len(h))
	for k := range h {
		out = append(out, k)
	}
	return out
}

// RoundTrip accepts supported inference POSTs on the configured endpoint.
func (c *InferenceClient) RoundTrip(req *http.Request) (*http.Response, error) {
	generation := c.responseCacheGeneration()
	expected := *c.api.base
	expected.Path += "chat/completions"
	responsesURL := *c.api.base
	responsesURL.Path += "responses"
	messagesURL := *c.api.base
	messagesURL.Path += "messages"
	u := *req.URL
	u.RawQuery = ""
	u.ForceQuery = false
	responses := u.String() == responsesURL.String()
	messages := u.String() == messagesURL.String()
	gatewayOnly := responses || messages
	if req.Method != "POST" || (u.String() != expected.String() && !gatewayOnly) || req.Body == nil {
		return nil, failure("api.invalid_input", nil)
	}
	defer req.Body.Close()
	if gatewayOnly && c.options.E2EE {
		return nil, detail("api.invalid_input", "expected", "Gateway Responses or Messages with field-level E2EE disabled")
	}
	body, e := io.ReadAll(req.Body)
	if e != nil {
		return nil, e
	}
	parsed, e := decodeObject(body)
	if e != nil {
		return nil, e
	}
	model, ok := parsed["model"].(string)
	if !ok || model == "" {
		return nil, failure("api.invalid_input", nil)
	}
	s, e := c.getSession(req.Context(), model)
	if e != nil {
		return nil, e
	}
	ctx, cancel := context.WithCancel(req.Context())
	stop := context.AfterFunc(c.ctx, cancel)
	r := req.Clone(ctx)
	r.Host = ""
	r.Header = c.api.headers.Clone()
	for k, v := range req.Header {
		r.Header[http.CanonicalHeaderKey(k)] = append([]string(nil), v...)
	}
	if auth := c.api.headers.Get("Authorization"); auth != "" {
		r.Header.Set("Authorization", auth)
	} else {
		r.Header.Del("Authorization")
	}
	if c.options.APIKey != "" {
		r.Header.Del("Api-Key")
	}
	removeE2EEHeaders(r.Header)
	if messages {
		r.Header.Del("X-Api-Key")
		if key := c.api.headers.Get("X-Api-Key"); key != "" {
			r.Header.Set("X-Api-Key", key)
		}
		if r.Header.Get("Anthropic-Version") == "" {
			r.Header.Set("Anthropic-Version", "2023-06-01")
		}
	}
	removeBodyHeaders(r.Header)
	r.Header.Set("Accept-Encoding", "identity")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set(NoAliasingHeader, "true")
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.TransferEncoding = nil
	r.Trailer = nil
	var prepared *PreparedE2EEChatRequest
	if c.options.E2EE {
		if s.selected == nil {
			stop()
			cancel()
			return nil, failure("policy.model_attestation_required", nil)
		}
		prepared, e = PrepareE2EEChatRequestWithVersion(r, E2EEModelKey{c.options.SigningAlgo, s.selected.SigningPublicKey}, c.options.E2EEVersion)
		if e != nil {
			stop()
			cancel()
			return nil, e
		}
		r = prepared.Request
		body, e = io.ReadAll(r.Body)
		if e != nil {
			stop()
			cancel()
			return nil, e
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
	} else if s.selected != nil && !messages {
		r.Header.Set("X-Model-Pub-Key", s.selected.SigningPublicKey)
	}
	// Prevent transport retries after a connection failure, even with an idempotency key.
	r.GetBody = nil
	response, e := s.transport.RoundTrip(r)
	if e != nil {
		stop()
		cancel()
		return nil, e
	}
	response.Body = &cancelBody{ReadCloser: response.Body, cancel: func() { stop(); cancel() }}
	if e = decodeResponse(response); e != nil {
		response.Body.Close()
		return nil, e
	}
	source := response.Body
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return response, nil
	}
	mediaType := mediaTypeEssence(response.Header.Get("Content-Type"))
	streaming := mediaType == "text/event-stream"
	if prepared != nil && prepared.version == E2EEVersion4 {
		if prepared.v4OuterStream && !streaming {
			source.Close()
			return nil, failure("e2ee.decryption_failed", nil)
		}
		if !prepared.v4OuterStream && (streaming || mediaType != "application/json") {
			source.Close()
			return nil, failure("e2ee.decryption_failed", nil)
		}
	}
	if !streaming {
		defer source.Close()
		wire, e := io.ReadAll(source)
		if e != nil {
			return nil, e
		}
		visible := wire
		if prepared != nil {
			visible, e = prepared.DecryptJSON(wire)
			if e != nil {
				return nil, e
			}
		}
		obj, e := decodeObject(visible)
		if e != nil {
			return nil, e
		}
		id, ok := obj["id"].(string)
		if !ok || id == "" {
			return nil, failure("api.invalid_response", nil)
		}
		if e = c.register(id, body, wire, s, gatewayOnly, generation); e != nil {
			return nil, e
		}
		response.Body = io.NopCloser(bytes.NewReader(visible))
		removeBodyHeaders(response.Header)
		response.ContentLength = int64(len(visible))
		return response, nil
	}
	capture := &captureReader{ReadCloser: source}
	id := ""
	failed := false
	messageStarted, terminalEventSeen := false, false
	observe := func(record []byte, data, event string, hasEvent bool) error {
		if messages && (!completeSSERecord(record) || event == "error" || data == "[DONE]") {
			return failure("api.invalid_response", nil)
		}
		if data == "[DONE]" && id == "" {
			return failure("api.invalid_response", nil)
		}
		if event == "error" {
			failed = true
		}
		if data != "" && data != "[DONE]" && event != "error" {
			obj, e := decodeObject([]byte(data))
			if e != nil {
				return e
			}
			if _, ok := obj["error"]; ok {
				failed = true
			}
			if obj["type"] == "error" {
				failed = true
			}
			if messages {
				kind, _ := obj["type"].(string)
				if kind == "" || (hasEvent && event != kind) {
					return failure("api.invalid_response", nil)
				}
				if kind == "message_stop" {
					terminalEventSeen = true
				}
				if kind == "message_start" {
					if messageStarted {
						return failure("api.invalid_response", nil)
					}
					messageStarted = true
					obj, _ = obj["message"].(map[string]any)
				} else {
					obj = nil
				}
			}
			if responses {
				// Output item IDs are not response IDs. Lifecycle events carry
				// the receipt ID inside their response object.
				response, exists := obj["response"]
				if !exists {
					return nil
				}
				switch obj["type"] {
				case "response.completed", "response.incomplete", "response.failed":
					terminalEventSeen = true
				}
				obj, _ = response.(map[string]any)
			} else if _, exists := obj["id"]; !exists {
				return nil
			}
			candidate, _ := obj["id"].(string)
			if candidate == "" || (id != "" && candidate != id) {
				return failure("api.invalid_response", nil)
			}
			id = candidate
		}
		return nil
	}
	finish := func() error {
		if failed || id == "" || (messages && !terminalEventSeen) {
			return failure("api.invalid_response", nil)
		}
		return c.register(id, body, capture.body.Bytes(), s, gatewayOnly, generation)
	}
	events := &sseReader{
		source: capture, reader: bufio.NewReader(capture), observe: observe,
		terminal: func() bool { return terminalEventSeen },
		finish:   finish,
	}
	if prepared != nil {
		if prepared.version == E2EEVersion4 {
			dec, decFinish, getStreamID := prepared.newV4SSEDecryptor()
			events.observe = nil
			events.decrypt = dec
			events.strictTail = true
			events.finish = func() error {
				if err := decFinish(); err != nil {
					return err
				}
				streamID := getStreamID()
				if streamID == "" {
					return failure("api.invalid_response", nil)
				}
				return c.register(streamID, body, capture.body.Bytes(), s, gatewayOnly, generation)
			}
		} else {
			dec, _ := prepared.newSSEDecryptor()
			events.decrypt = dec
		}
	}
	response.Body = events
	removeBodyHeaders(response.Header)
	response.ContentLength = -1
	return response, nil
}

func mediaTypeEssence(contentType string) string {
	if idx := strings.IndexByte(contentType, ';'); idx >= 0 {
		contentType = contentType[:idx]
	}
	return strings.TrimSpace(strings.ToLower(contentType))
}

type cancelBody struct {
	io.ReadCloser
	cancel func()
	once   sync.Once
}

func (b *cancelBody) Close() error { e := b.ReadCloser.Close(); b.once.Do(b.cancel); return e }

func (c *InferenceClient) register(id string, request, response []byte, s *session, gatewayOnly bool, generation uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return failure("api.client_closed", nil)
	}
	if generation != c.responseGeneration {
		return nil
	}
	if c.responseTTL == 0 {
		return nil
	}
	if existing := c.responses[id]; existing != nil && time.Now().Before(existing.expires) {
		return failure("api.duplicate_completion_id", nil)
	}
	c.prune(time.Now())
	c.responses[id] = &responseRecord{
		request:     append([]byte(nil), request...),
		response:    append([]byte(nil), response...),
		session:     s,
		gatewayOnly: gatewayOnly,
		expires:     time.Now().Add(c.responseTTL),
	}
	return nil
}

func (c *InferenceClient) verifyResponse(ctx context.Context, id string) (VerifiedCompletionResult, error) {
	c.mu.Lock()
	record := c.responses[id]
	if record == nil || !time.Now().Before(record.expires) {
		c.mu.Unlock()
		return VerifiedCompletionResult{}, failure("api.completion_not_found", nil)
	}
	p := record.verifying
	if p == nil {
		// A retry may release the cached bodies while a canceled lookup is returning.
		captured := *record
		p = startVerification(c, func(ctx context.Context) (VerifiedCompletionResult, error) {
			return c.verifyRecord(ctx, id, &captured)
		}, func(_ VerifiedCompletionResult, err error) {
			var sdk *Error
			if err != nil &&
				(errors.Is(err, context.Canceled) ||
					errors.Is(err, context.DeadlineExceeded) ||
					(errors.As(err, &sdk) && (sdk.Retryable || sdk.Code == "api.completion_signature_unavailable"))) {
				record.verifying = nil
			} else {
				// Cached outcomes no longer need the captured wire bytes.
				record.request, record.response, record.session = nil, nil, nil
			}
		})
		record.verifying = p
	}
	p.waiters++
	c.mu.Unlock()
	return p.wait(ctx, c, func() { record.verifying = nil })
}

func (c *InferenceClient) verifyRecord(ctx context.Context, id string, r *responseRecord) (VerifiedCompletionResult, error) {
	sig, e := r.session.api.FetchCompletionSignature(ctx, id, c.options.SigningAlgo)
	if e != nil {
		return VerifiedCompletionResult{}, e
	}
	if sig.Signer.SigningAlgo != c.options.SigningAlgo {
		return VerifiedCompletionResult{}, failure("signature.signer_mismatch", nil)
	}
	if r.gatewayOnly && sig.Kind != "gateway" {
		return VerifiedCompletionResult{}, failure("signature.kind_mismatch", nil)
	}

	var attestation VerifiedCompletionAttestation
	var attestations []VerifiedModelAttestation
	if sig.Kind == "gateway" {
		if err := VerifyGatewayResponse(r.request, r.response, sig, r.session.gateway); err != nil {
			return VerifiedCompletionResult{}, err
		}
		attestation = &r.session.gateway
	} else {
		if r.session.selected == nil {
			return VerifiedCompletionResult{}, failure("signature.kind_mismatch", nil)
		}
		if err := VerifyModelResponse(r.request, r.response, sig, *r.session.selected); err != nil {
			return VerifiedCompletionResult{}, err
		}
		attestations, e = FindModelAttestationsForSignature(r.session.models, sig)
		if e != nil {
			return VerifiedCompletionResult{}, e
		}
		attestation = r.session.selected
	}
	return VerifiedCompletionResult{ID: id, CompletionID: id, SignatureKind: sig.Kind, Signature: sig, Attestation: attestation, Attestations: attestations}, nil
}

// CreateChatCompletion accepts ordinary or future OpenAI fields and returns JSON.
// For streaming or typed requests, use HTTPClient with the official Go OpenAI SDK.
func (c *InferenceClient) CreateChatCompletion(ctx context.Context, request any) (json.RawMessage, error) {
	return c.createJSON(ctx, "chat/completions", request)
}

func (c *InferenceClient) createJSON(ctx context.Context, path string, request any) (json.RawMessage, error) {
	body, e := json.Marshal(request)
	if e != nil {
		return nil, e
	}
	if path == "responses" || path == "messages" {
		parsed, err := decodeObject(body)
		if err != nil {
			return nil, err
		}
		if parsed["stream"] == true {
			return nil, detail("api.invalid_input", "expected", "use HTTPClient for streaming Responses or Messages")
		}
	}
	req, e := http.NewRequestWithContext(ctx, "POST", c.api.endpoint(path, nil), bytes.NewReader(body))
	if e != nil {
		return nil, e
	}
	res, e := (&http.Client{Transport: c, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, detail("api.http_status", "status", res.StatusCode)
	}
	return io.ReadAll(res.Body)
}
