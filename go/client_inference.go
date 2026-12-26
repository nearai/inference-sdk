// Package nearai provides verified NEAR AI inference, including streaming,
// deployment attestation, response signatures, E2EE, and OHTTP.
package nearai

import (
	"context"
	"net/http"
	"sync"
	"time"
)

// InferenceClient provides verified Gateway inference. Close it when finished.
// Call VerifyResponse after consuming the result or stream to verify its receipt.
type InferenceClient struct {
	*clientState
	Chat       ChatService
	Embeddings EmbeddingsService
	Images     ImagesService
	Responses  ResponsesService
	Messages   MessagesService
}

// Copies of a client share the same sessions, receipts and lifetime.
type clientState struct {
	inference
	cancel                      context.CancelFunc
	mu                          sync.Mutex
	sessions                    map[string]*session
	pending                     map[string]*pendingSession
	responses                   map[string]*responseRecord
	responseGeneration          uint64
	transports                  map[string]*http.Transport
	wg                          sync.WaitGroup
	closed                      bool
	attestationTTL, responseTTL time.Duration
}

// NewInferenceClient creates an independent Gateway session and receipt cache.
func NewInferenceClient(o InferenceOptions) (*InferenceClient, error) {
	if o.SigningAlgo.isMLDSA() && o.E2EE && o.ModelKeyMode == "" {
		o.ModelKeyMode = "ephemeral"
	}
	if err := o.validateEncryption(); err != nil {
		return nil, err
	}
	c, err := newClientState(o)
	if err != nil {
		return nil, err
	}
	c.wg.Add(1)
	go c.expireRecords()
	return &InferenceClient{
		clientState: c,
		Chat:        ChatService{Completions: c.chatCompletions()},
		Embeddings:  EmbeddingsService{client: &c.inference},
		Images:      ImagesService{client: &c.inference},
		Responses:   c.responsesService(),
		Messages:    c.messagesService(),
	}, nil
}

func newClientState(o InferenceOptions) (*clientState, error) {
	if o.SigningAlgo == "" {
		o.SigningAlgo = Ed25519
	}
	if err := o.validateSessionOptions(); err != nil {
		return nil, err
	}
	api, err := newCloudAPI(o.ClientOptions)
	if err != nil {
		return nil, err
	}
	api.maxRetries = o.MaxRetries
	configureClientVerifiers(&o.GatewayVerification, &o.ModelVerification)
	ctx, cancel := context.WithCancel(context.Background())
	client := &clientState{
		inference:      inference{options: o, api: api, ctx: ctx},
		cancel:         cancel,
		sessions:       make(map[string]*session),
		pending:        make(map[string]*pendingSession),
		responses:      make(map[string]*responseRecord),
		transports:     make(map[string]*http.Transport),
		attestationTTL: cacheTTL(o.AttestationTTL),
		responseTTL:    cacheTTL(o.ResponseTTL),
	}
	client.startRequest = client.clientTarget
	return client, nil
}

func withClientLifetime(ctx, lifetime context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(lifetime, cancel)
	return ctx, func() { stop(); cancel() }
}

func (c *clientState) expireRecords() {
	defer c.wg.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case now := <-ticker.C:
			c.mu.Lock()
			c.prune(now)
			c.mu.Unlock()
		}
	}
}
func (c *clientState) prune(now time.Time) {
	for k, v := range c.sessions {
		if !now.Before(v.expires) {
			delete(c.sessions, k)
		}
	}
	for k, v := range c.responses {
		if v.expired(now) {
			delete(c.responses, k)
		}
	}
}

func (c *clientState) Close() error {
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
