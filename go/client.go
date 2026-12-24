package nearai

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"time"
)

type session struct {
	retiredKeys []string
	result      AttestationVerificationResult
	direct      *VerifiedDirectModelAttestations
	selected    *VerifiedAttestation
	api         *AttestationClient
	transport   http.RoundTripper
	expires     time.Time
}
type pendingSession struct {
	done  chan struct{}
	value *session
	err   error
}
type responseRecord struct {
	verifyReceipt     func(context.Context) (VerifiedCompletionResult, error)
	request, response []byte
	session           *session
	expires           time.Time
	invalidStream     bool
	verifying         *pendingResponse
	gatewayOnly       bool
}
type pendingResponse struct {
	done  chan struct{}
	value VerifiedCompletionResult
	err   error
}

// InferenceClient provides verified Gateway inference. Close it when finished.
// Call VerifyResponse after consuming the result or stream to verify its receipt.
type InferenceClient struct {
	*inferenceClient
	Chat      ChatService
	Responses ResponsesService
	Messages  MessagesService
}

type inferenceClient struct {
	modelProfile                SigningAlgo
	options                     InferenceOptions
	api                         *AttestationClient
	ctx                         context.Context
	cancel                      context.CancelFunc
	mu                          sync.Mutex
	pqClients                   map[pqClientKey]*pqClient
	pqPending                   map[pqClientKey]*pqClient
	pendingIDs                  map[string]uint64
	sessions                    map[string]*session
	pending                     map[string]*pendingSession
	responses                   map[string]*responseRecord
	responseGeneration          uint64
	transports                  map[string]*http.Transport
	wg                          sync.WaitGroup
	closed                      bool
	attestationTTL, responseTTL time.Duration
}

func NewInferenceClient(o InferenceOptions) (*InferenceClient, error) {
	core, err := newInferenceClient(o, false)
	if err != nil {
		return nil, err
	}
	c := &InferenceClient{inferenceClient: core, Chat: core.chatService()}
	c.initGatewayServices()
	return c, nil
}

func newInferenceClient(o InferenceOptions, direct bool) (*inferenceClient, error) {
	if o.MaxRetries < 0 {
		return nil, detail("api.invalid_input", "field", "MaxRetries")
	}
	if o.SigningAlgo == "" {
		o.SigningAlgo = Ed25519
	}
	var profile SigningAlgo
	if o.SigningAlgo.isMLDSA() {
		if direct || o.OHTTP || o.E2EEVersion == E2EEVersion3 {
			return nil, detail("api.invalid_input", "field", "SigningAlgo")
		}
		// The Gateway authenticates the transport independently of the model receipt.
		if o.E2EE {
			profile, o.SigningAlgo = o.SigningAlgo, Ed25519
		}
	}
	if (o.SigningAlgo != Ed25519 && o.SigningAlgo != ECDSA && !o.SigningAlgo.isMLDSA()) || (o.OHTTP && o.SigningAlgo != Ed25519) {
		return nil, failure("api.invalid_input", nil)
	}
	if o.ModelKeyMode != "" && (o.ModelKeyMode != "ephemeral" || direct || !o.E2EE ||
		(o.E2EEVersion != 0 && o.E2EEVersion != E2EEVersion4)) {
		return nil, failure("api.invalid_input", nil)
	}
	if o.E2EEVersion != 0 && o.E2EEVersion != E2EEVersion3 && o.E2EEVersion != E2EEVersion4 {
		return nil, failure("api.invalid_input", nil)
	}
	a, e := newAPIClient(o.ClientOptions, direct)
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
	if direct && o.goldenMeasurements != nil {
		return nil, failure("api.invalid_input", nil)
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &inferenceClient{
		modelProfile:   profile,
		options:        o,
		api:            a,
		ctx:            ctx,
		cancel:         cancel,
		pqClients:      make(map[pqClientKey]*pqClient),
		sessions:       map[string]*session{},
		pending:        map[string]*pendingSession{},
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

func (c *inferenceClient) prune(now time.Time) {
	for key, client := range c.pqClients {
		if e := client.evidence.Load(); e == nil || now.Sub(e.started) >= c.attestationTTL {
			delete(c.pqClients, key)
		}
	}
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

// HTTPClient returns an adapter that can be supplied to openai-go WithHTTPClient.
func (c *inferenceClient) HTTPClient() *http.Client {
	return &http.Client{Transport: c, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (c *inferenceClient) BaseURL() string { return c.api.base.String() }

// ClearResponseCache releases captured responses while keeping the client reusable.
func (c *inferenceClient) ClearResponseCache() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.responseGeneration++
	clear(c.responses)
	clear(c.pendingIDs)
}

func (c *inferenceClient) responseCacheGeneration() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.responseGeneration
}

func (c *inferenceClient) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	clear(c.pqClients)
	clear(c.pqPending)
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

func cloneAttestation(a VerifiedAttestation) VerifiedAttestation {
	boot := &a.BootMeasurements
	boot.MRTD = bytes.Clone(boot.MRTD)
	boot.RTMR0 = bytes.Clone(boot.RTMR0)
	boot.RTMR1 = bytes.Clone(boot.RTMR1)
	boot.RTMR2 = bytes.Clone(boot.RTMR2)
	a.AdvisoryIDs = append([]string(nil), a.AdvisoryIDs...)
	a.Deployment = cloneDeployment(a.Deployment)
	a.Report.EventLog = bytes.Clone(a.Report.EventLog)
	if payload := a.Report.NvidiaPayload; payload != nil {
		value := *payload
		a.Report.NvidiaPayload = &value
	}
	if source := a.Report.ComposeManagerAttestation; source != nil {
		manager := *source
		manager.EventLog = bytes.Clone(source.EventLog)
		manager.Actions = cloneActions(source.Actions)
		a.Report.ComposeManagerAttestation = &manager
	}
	return a
}

func cloneResult(r AttestationVerificationResult) AttestationVerificationResult {
	if r.Gateway != nil {
		v := cloneAttestation(*r.Gateway)
		r.Gateway = &v
	}
	r.Models = cloneAttestations(r.Models)
	return r
}

func cloneAttestations(items []VerifiedAttestation) []VerifiedAttestation {
	out := append([]VerifiedAttestation(nil), items...)
	for i := range out {
		out[i] = cloneAttestation(out[i])
	}
	return out
}

func (c *InferenceClient) Verify(ctx context.Context, model string) (AttestationVerificationResult, error) {
	return c.VerifyWithOptions(ctx, model, VerifyOptions{})
}

// VerifyWithOptions verifies a model's deployment with the requested cache behavior.
func (c *InferenceClient) VerifyWithOptions(ctx context.Context, model string, options VerifyOptions) (AttestationVerificationResult, error) {
	if c.modelProfile != "" {
		return c.verifyPQ(ctx, model, options.ForceRefresh)
	}
	s, summary, e := c.preflight(ctx, model, options)
	if e != nil {
		return AttestationVerificationResult{}, e
	}
	result := cloneResult(s.result)
	result.goldenMeasurements = summary
	return result, nil
}

func (c *inferenceClient) getSession(ctx context.Context, model string) (*session, error) {
	if c.retryCount(ctx) < 0 {
		return nil, detail("api.invalid_input", "field", "MaxRetries")
	}
	s, _, err := c.preflight(ctx, model, VerifyOptions{})
	return s, err
}

func (c *inferenceClient) getSessionWithOptions(ctx context.Context, model string, options VerifyOptions) (*session, error) {
	if model == "" || model == "." || model == ".." {
		return nil, failure("api.invalid_input", nil)
	}
	return c.loadSession(ctx, model, options.ForceRefresh, func(ctx context.Context) (*session, error) {
		return c.createSession(ctx, model)
	})
}

// The empty key is reserved for the pinned Gateway, independent of the model.
const gatewaySessionKey = ""

func (c *inferenceClient) loadSession(ctx context.Context, key string, refresh bool, load func(context.Context) (*session, error)) (*session, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, failure("api.client_closed", nil)
	}
	if s := c.sessions[key]; !refresh && s != nil && time.Now().Before(s.expires) {
		c.mu.Unlock()
		return s, nil
	}
	p := c.pending[key]
	if p == nil {
		p = &pendingSession{done: make(chan struct{})}
		c.pending[key] = p
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			ctx, cancel := context.WithTimeout(c.ctx, 2*time.Minute)
			defer cancel()
			s, e := load(ctx)
			c.mu.Lock()
			defer c.mu.Unlock()
			p.value, p.err = s, e
			delete(c.pending, key)
			if e == nil && !c.closed && c.attestationTTL > 0 {
				c.prune(time.Now())
				s.expires = time.Now().Add(c.attestationTTL)
				c.sessions[key] = s
			}
			close(p.done)
		}()
	}
	c.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.ctx.Done():
		return nil, failure("api.client_closed", nil)
	case <-p.done:
		return p.value, p.err
	}
}

// Authenticate the Gateway before constructing a credential-bearing transport.
func (c *inferenceClient) verifiedGateway(ctx context.Context) (*session, *OHTTPAttestation, error) {
	o := c.options
	transport := c.api.http.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	s := &session{api: c.api, transport: transport}
	fetched, e := c.api.FetchGatewayAttestation(ctx, FetchOptions{SigningAlgo: o.SigningAlgo, DisableTLSBinding: o.DisableTLSBinding})
	if e != nil {
		return nil, nil, e
	}
	verified, e := VerifyGatewayAttestation(ctx, fetched.Attestation, fetched.ClientBinding, o.GatewayVerification)
	if e != nil {
		return nil, nil, e
	}
	if verified.Signer.SigningAlgo != o.SigningAlgo {
		return nil, nil, failure("signature.signer_mismatch", nil)
	}
	s.result.Gateway = &verified
	if !o.DisableTLSBinding {
		base, ok := transport.(*http.Transport)
		if !ok {
			return nil, nil, detail("api.invalid_input", "reason", "TLS pinning requires *http.Transport")
		}
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return nil, nil, failure("api.client_closed", nil)
		}
		pinned := c.transports[verified.SPKIFingerprint]
		if pinned == nil {
			pinned, e = newPinnedTransport(base, verified.SPKIFingerprint, func() {
				c.mu.Lock()
				defer c.mu.Unlock()
				if cached := c.sessions[gatewaySessionKey]; cached != nil && cached.transport == pinned {
					delete(c.sessions, gatewaySessionKey)
				}
			})
			if e != nil {
				c.mu.Unlock()
				return nil, nil, e
			}
			// Bound pools across Gateway key rotations. Eviction closes idle
			// sockets; sessions still holding a pool may finish normally.
			if len(c.transports) >= 16 {
				for key, old := range c.transports {
					old.CloseIdleConnections()
					delete(c.transports, key)
					break
				}
			}
			c.transports[verified.SPKIFingerprint] = pinned
		}
		c.mu.Unlock()
		s.transport = pinned
		api := *c.api
		client := *c.api.http
		client.Transport = pinned
		api.http = &client
		s.api = &api
	}

	return s, fetched.OHTTPAttestation, nil
}

func (c *inferenceClient) createSession(ctx context.Context, model string) (*session, error) {
	o := c.options
	s := &session{api: c.api}
	transport := c.api.http.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	s.transport = transport
	opts := o.modelOptions(model)
	configureOHTTP := func(attestation *OHTTPAttestation, signer SigningIdentity) error {
		if !o.OHTTP {
			return nil
		}
		if attestation == nil {
			return failure("ohttp.attestation_required", nil)
		}
		config, e := VerifyOHTTPKeyConfig(*attestation, signer)
		if e != nil {
			return e
		}
		s.transport, e = NewOHTTPTransport(config, c.BaseURL(), s.transport, headerNames(c.api.headers))
		return e
	}
	if c.api.direct {
		fetched, e := c.api.FetchModelAttestations(ctx, model, FetchOptions{SigningAlgo: o.SigningAlgo})
		if e != nil {
			return nil, e
		}
		verified, e := verifyDirectModelAttestations(ctx, fetched, opts)
		if e != nil {
			return nil, e
		}
		s.direct = &verified
		s.result.Models = verified.Attestations
		if e := configureOHTTP(fetched.OHTTPAttestation, verified.ServingAttestation.Signer); e != nil {
			return nil, e
		}
	} else {
		gateway, attestation, e := c.verifiedGateway(ctx)
		if e != nil {
			return nil, e
		}
		s = gateway
		if e := configureOHTTP(attestation, s.result.Gateway.Signer); e != nil {
			return nil, e
		}
		if o.SigningAlgo.isMLDSA() {
			if opts.DeploymentVerifier != nil || opts.Policy.AcceptedTCBStatuses != nil || opts.Policy.RequireGPUEvidence {
				return nil, failure("policy.model_attestation_required", nil)
			}
			s.result.VerifiedAt = time.Now()
			return s, nil
		}
		metadata, e := s.api.FetchModelMetadata(ctx, model)
		if e != nil {
			return nil, e
		}
		if SupportsNearModelAttestation(metadata) {
			fetchedModelAttestations, e := s.api.FetchModelAttestations(ctx, model, FetchOptions{SigningAlgo: o.SigningAlgo, KeyMode: o.ModelKeyMode})
			if e != nil {
				return nil, e
			}
			if len(fetchedModelAttestations.Attestations) == 0 {
				return nil, failure("policy.model_attestation_required", nil)
			}
			var firstVerificationError error
			for _, report := range fetchedModelAttestations.Attestations {
				modelReport, e := VerifyModelAttestation(ctx, report, fetchedModelAttestations.ClientBinding, opts)
				if e != nil {
					if o.ModelKeyMode != "ephemeral" {
						return nil, e
					}
					if firstVerificationError == nil {
						firstVerificationError = e
					}
					continue
				}
				s.result.Models = append(s.result.Models, modelReport)
			}
			if len(s.result.Models) == 0 {
				return nil, firstVerificationError
			}
		} else if o.E2EE || o.goldenMeasurements != nil || o.DeploymentPolicy != nil || opts.DeploymentVerifier != nil ||
			opts.Policy.AcceptedTCBStatuses != nil || opts.Policy.RequireGPUEvidence {
			return nil, failure("policy.model_attestation_required", nil)
		}
	}
	s.selected = selectModelAttestation(s, o, rand.IntN)

	if len(s.result.Models) > 0 && s.selected == nil {
		return nil, failure("e2ee.model_public_key_required", nil)
	}
	s.result.VerifiedAt = time.Now()
	return s, nil
}

func selectModelAttestation(s *session, o InferenceOptions, choose func(int) int) *VerifiedAttestation {
	var eligible []*VerifiedAttestation
	for i := range s.result.Models {
		candidate := &s.result.Models[i]
		if candidate.Signer.SigningAlgo != o.SigningAlgo || candidate.SigningPublicKey == "" {
			continue
		}
		if s.direct != nil && o.OHTTP && (candidate.Signer.SigningAlgo != s.direct.ServingAttestation.Signer.SigningAlgo || !sameHex(candidate.Signer.SigningAddress, s.direct.ServingAttestation.Signer.SigningAddress)) {
			continue
		}
		retired := false
		for _, key := range s.retiredKeys {
			if sameHex(key, candidate.SigningPublicKey) {
				retired = true
				break
			}
		}
		if retired {
			continue
		}
		eligible = append(eligible, candidate)
	}

	if len(eligible) == 0 {
		return nil
	}
	if o.ModelKeyMode == "ephemeral" && len(eligible) > 1 {
		return eligible[choose(len(eligible))]
	}
	return eligible[0]
}

func headerNames(h http.Header) []string {
	out := make([]string, 0, len(h))
	for k := range h {
		out = append(out, k)
	}
	return out
}

func headerReceiptRoute(path string) bool {
	switch path {
	case "embeddings", "score", "rerank", "images/generations":
		return true
	}
	return false
}

// RoundTrip accepts POSTs to supported inference endpoints.
func (c *inferenceClient) RoundTrip(req *http.Request) (*http.Response, error) {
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
	if c.options.SigningAlgo.isMLDSA() {
		path := strings.TrimPrefix(u.Path, c.api.base.Path)
		if path == "completions" || headerReceiptRoute(path) {
			expected.Path = u.Path
		}
		if !strings.HasPrefix(u.Path, c.api.base.Path) || req.URL.RawQuery != "" {
			return nil, failure("api.invalid_input", nil)
		}
	}
	if c.modelProfile != "" {
		if req.Method != http.MethodPost || req.Body == nil || req.URL.RawQuery != "" {
			return nil, failure("api.invalid_input", nil)
		}
		switch u.Path {
		case "/v1/chat/completions", "/v1/embeddings", "/v1/rerank", "/v1/score", "/v1/images/generations":
			expected.Path = c.api.base.Path + strings.TrimPrefix(u.Path, "/v1/")
		default:
			return nil, failure("api.invalid_input", nil)
		}
	}
	if req.Method != "POST" || (u.String() != expected.String() && !gatewayOnly) || req.Body == nil {
		return nil, failure("api.invalid_input", nil)
	}
	defer req.Body.Close()
	if gatewayOnly && (c.api.direct || c.options.E2EE) {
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
	return c.retryInference(req.Context(), func() (*http.Response, error) {
		if c.modelProfile != "" {
			return c.sendPQ(req, u.Path, model, body, generation)
		}
		return c.sendCompletion(req, model, body, messages, responses, generation)
	})
}

func (c *inferenceClient) sendCompletion(req *http.Request, model string, body []byte, messages, responses bool, generation uint64) (*http.Response, error) {
	gatewayOnly := messages || responses || c.options.SigningAlgo.isMLDSA()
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
	if c.options.SigningAlgo.isMLDSA() {
		r.Header.Set("X-Signing-Algo", string(c.options.SigningAlgo))
	}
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
		if c.options.ModelKeyMode == "ephemeral" {
			r.Header.Set("X-Key-Mode", "ephemeral")
		}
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
		return nil, classifySendError(e)
	}
	response.Body = &cancelBody{ReadCloser: response.Body, cancel: func() { stop(); cancel() }}
	if e = decodeResponse(response); e != nil {
		response.Body.Close()
		return nil, e
	}
	source := response.Body
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		if c.options.ModelKeyMode == "ephemeral" && (response.StatusCode == http.StatusConflict || response.StatusCode == http.StatusTooManyRequests || response.StatusCode == http.StatusServiceUnavailable) {
			body, err := io.ReadAll(source)
			source.Close()
			if err != nil {
				return nil, err
			}
			if isStaleModelKey(body) || isEphemeralReplicaUnavailable(body) {
				c.mu.Lock()
				if c.sessions[model] == s {
					next := *s
					next.retiredKeys = append(append([]string(nil), s.retiredKeys...), s.selected.SigningPublicKey)
					next.selected = selectModelAttestation(&next, c.options, rand.IntN)
					if next.selected == nil {
						delete(c.sessions, model)
					} else {
						c.sessions[model] = &next
					}
				}
				c.mu.Unlock()
			}
			response.Body = io.NopCloser(bytes.NewReader(body))
		}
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
	if streaming && c.options.SigningAlgo.isMLDSA() && headerReceiptRoute(strings.TrimPrefix(req.URL.Path, c.api.base.Path)) {
		source.Close()
		return nil, failure("api.invalid_response", nil)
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
		id, _ := obj["id"].(string)
		if c.options.SigningAlgo.isMLDSA() && headerReceiptRoute(strings.TrimPrefix(req.URL.Path, c.api.base.Path)) {
			id = response.Header.Get("Inference-Id")
		}
		if strings.TrimSpace(id) == "" {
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
	messageStarted, terminalEventSeen := false, false
	events := &sseReader{
		source: capture, reader: bufio.NewReader(capture),
		terminal: func() bool { return terminalEventSeen },
	}
	getStreamID := func() string { return id }
	rememberInvalidStream := func() {
		if streamID := getStreamID(); streamID != "" {
			_ = c.storeResponse(streamID, generation, responseRecord{invalidStream: true})
		}
	}
	events.observe = func(record []byte, data, event string, hasEvent bool) error {
		if messages && (!completeSSERecord(record) || data == "[DONE]") {
			return failure("api.invalid_response", nil)
		}
		if data == "[DONE]" && id == "" {
			return failure("api.invalid_response", nil)
		}
		if event == "error" || (data != "" && data != "[DONE]") {
			obj, e := decodeObject([]byte(data))
			if e != nil {
				return e
			}
			if _, hasError := obj["error"]; event == "error" || obj["type"] == "error" || hasError {
				// Deliver the provider event before reporting the stream error on the next read.
				events.pendingErr = failure("api.invalid_response", nil)
				rememberInvalidStream()
				events.onError = nil
				_ = events.Close()
				capture.body = bytes.Buffer{}
				return nil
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
				switch obj["type"] {
				case "response.completed", "response.incomplete", "response.failed":
					terminalEventSeen = true
				}
				response, exists := obj["response"]
				if !exists && !terminalEventSeen {
					return nil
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
	events.finish = func() error {
		if id == "" || (messages && !terminalEventSeen) {
			return failure("api.invalid_response", nil)
		}
		return c.register(id, body, capture.body.Bytes(), s, gatewayOnly, generation)
	}
	events.onError = func(err error) {
		var sdk *Error
		if errors.As(err, &sdk) && sdk.Code == "api.invalid_response" {
			rememberInvalidStream()
		}
	}
	if prepared != nil {
		if prepared.version == E2EEVersion4 {
			dec, decFinish, authenticatedID := prepared.newV4SSEDecryptor()
			getStreamID = authenticatedID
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

func (c *inferenceClient) register(id string, request, response []byte, s *session, gatewayOnly bool, generation uint64) error {
	return c.storeResponse(id, generation, responseRecord{
		request: request, response: response, session: s, gatewayOnly: gatewayOnly,
	})
}

// Reserve before delivering the first identified event. A pending stream
// has no receipt to verify until its final authenticated frame arrives.
func (c *inferenceClient) reserveID(id string, generation uint64) (func(), error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, failure("api.client_closed", nil)
	}
	if c.responseTTL == 0 || c.responseGeneration != generation {
		return func() {}, nil
	}
	if c.pendingIDs == nil {
		c.pendingIDs = make(map[string]uint64)
	}
	_, pending := c.pendingIDs[id]
	current := c.responses[id]
	if pending || current != nil && time.Now().Before(current.expires) {
		return nil, failure("api.duplicate_completion_id", nil)
	}
	c.pendingIDs[id] = generation
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if generation == c.responseGeneration {
			delete(c.pendingIDs, id)
		}
	}, nil
}

func (c *inferenceClient) storeResponse(id string, generation uint64, record responseRecord) error {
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
	record.request = bytes.Clone(record.request)
	record.response = bytes.Clone(record.response)
	record.expires = time.Now().Add(c.responseTTL)
	c.responses[id] = &record
	return nil
}

func (c *inferenceClient) VerifyResponse(ctx context.Context, id string) (VerifiedCompletionResult, error) {
	c.mu.Lock()
	record := c.responses[id]
	if record == nil || !time.Now().Before(record.expires) {
		c.mu.Unlock()
		return VerifiedCompletionResult{}, failure("api.completion_not_found", nil)
	}
	if record.invalidStream {
		c.mu.Unlock()
		return VerifiedCompletionResult{}, failure("api.invalid_response", nil)
	}
	p := record.verifying
	if p == nil {
		p = &pendingResponse{done: make(chan struct{})}
		record.verifying = p
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			ctx, cancel := context.WithTimeout(c.ctx, 2*time.Minute)
			defer cancel()
			value, e := c.verifyRecord(ctx, id, record)
			c.mu.Lock()
			defer c.mu.Unlock()
			p.value, p.err = value, e
			var sdk *Error
			if e != nil &&
				(errors.Is(e, context.Canceled) ||
					errors.Is(e, context.DeadlineExceeded) ||
					(errors.As(e, &sdk) && (sdk.Retryable || sdk.Code == "api.completion_signature_unavailable"))) {
				record.verifying = nil
			} else {
				// Cached outcomes no longer need the captured wire bytes.
				record.request, record.response, record.session = nil, nil, nil
				record.verifyReceipt = nil
			}
			close(p.done)
		}()
	}
	c.mu.Unlock()
	select {
	case <-ctx.Done():
		return VerifiedCompletionResult{}, ctx.Err()
	case <-c.ctx.Done():
		return VerifiedCompletionResult{}, failure("api.client_closed", nil)
	case <-p.done:
		result := p.value
		if result.Attestation != nil {
			a := cloneAttestation(*result.Attestation)
			result.Attestation = &a
		}
		result.Attestations = cloneAttestations(result.Attestations)
		return result, p.err
	}
}

func (c *inferenceClient) verifyRecord(ctx context.Context, id string, r *responseRecord) (VerifiedCompletionResult, error) {
	if r.verifyReceipt != nil {
		return r.verifyReceipt(ctx)
	}
	sig, e := r.session.api.FetchCompletionSignature(ctx, id, c.options.SigningAlgo)
	if e != nil {
		return VerifiedCompletionResult{}, e
	}
	if sig.Signer.SigningAlgo != c.options.SigningAlgo {
		return VerifiedCompletionResult{}, failure("signature.signer_mismatch", nil)
	}
	if c.options.ModelKeyMode == "ephemeral" && sig.Kind != "provider_tee" {
		return VerifiedCompletionResult{}, failure("signature.kind_mismatch", nil)
	}
	if r.gatewayOnly && sig.Kind != "gateway" {
		return VerifiedCompletionResult{}, failure("signature.kind_mismatch", nil)
	}
	var a *VerifiedAttestation
	if sig.Kind == "gateway" {
		a = r.session.result.Gateway
		if a != nil {
			e = VerifyGatewayResponse(r.request, r.response, sig, *a, id)
		}
	} else {
		a = r.session.selected
		if a != nil {
			e = VerifyModelResponse(r.request, r.response, sig, *a)
		}
	}
	if a == nil {
		return VerifiedCompletionResult{}, failure("signature.kind_mismatch", nil)
	}
	if e != nil {
		return VerifiedCompletionResult{}, e
	}
	var attestations []VerifiedAttestation
	if sig.Kind == "provider_tee" {
		// The selected-key check above still applies; a different preflight-verified
		// signer must not satisfy a request routed to the selected key.
		attestations, e = matchingModelAttestations(r.session.result.Models, sig)
		if e != nil {
			return VerifiedCompletionResult{}, e
		}
	}
	result := VerifiedCompletionResult{ID: id, CompletionID: id, SignatureKind: sig.Kind, Signature: sig, Attestations: attestations}
	if !c.api.direct {
		result.Attestation = a
	}
	return result, nil
}

const staleModelKeyCode = "stale_model_key"

func isStaleModelKey(body []byte) bool {
	var rejection struct {
		Error struct{ Code string } `json:"error"`
	}
	return json.Unmarshal(body, &rejection) == nil && rejection.Error.Code == staleModelKeyCode
}

func isEphemeralReplicaUnavailable(body []byte) bool {
	var parsed struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	return json.Unmarshal(body, &parsed) == nil && parsed.Error.Code == "ephemeral_replica_unavailable"
}

func (o InferenceOptions) modelOptions(model string) VerificationOptions {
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
	return opts
}
