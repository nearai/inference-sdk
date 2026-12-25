package nearai

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

type captureReader struct {
	enabled bool
	io.ReadCloser
	body bytes.Buffer
}

func (c *captureReader) Read(p []byte) (int, error) {
	n, e := c.ReadCloser.Read(p)
	if c.enabled {
		c.body.Write(p[:n])
	}
	return n, e
}

func (x *exchange) captureCompletion(res *http.Response) (*http.Response, error) {
	media := mediaTypeEssence(res.Header.Get("Content-Type"))
	stream := media == "text/event-stream"
	if p := x.encryption; p != nil && p.version == E2EEVersion4 {
		if stream != p.v4OuterStream || !stream && media != "application/json" {
			res.Body.Close()
			return nil, detail("e2ee.decryption_failed", "field", "content_type")
		}
	}
	if expected, ok := x.input.original.Context().Value(expectStream{}).(bool); ok && expected != stream {
		res.Body.Close()
		return nil, failure("api.invalid_response", nil)
	}
	if stream {
		res.Body = x.captureStream(res.Body)
		removeBodyHeaders(res.Header)
		res.ContentLength = -1
		return res, nil
	}
	return x.receiveJSON(res)
}

func (x *exchange) receiveJSON(res *http.Response) (*http.Response, error) {
	defer res.Body.Close()
	wire, err := io.ReadAll(res.Body)
	if err != nil {
		if x.input.endpoint == systemOneEndpoint {
			return nil, decisionTransportError("response_body", err)
		}
		return nil, err
	}
	visible := wire
	if x.encryption != nil {
		visible, err = x.encryption.DecryptJSON(wire)
		if err != nil {
			return nil, err
		}
	}
	id, err := x.responseID(res.Header, visible)
	if err != nil {
		return nil, err
	}
	if id != "" && x.client.retainResponse() {
		record := x.newResponseRecord()
		record.response = bytes.Clone(wire)
		if err := x.client.storeResponse(id, x.input.generation, record); err != nil {
			return nil, err
		}
	}
	res.Body = io.NopCloser(bytes.NewReader(visible))
	removeBodyHeaders(res.Header)
	res.ContentLength = int64(len(visible))
	return res, nil
}

func (x *exchange) responseID(headers http.Header, body []byte) (string, error) {
	r := x.input
	if r.endpoint == systemOneEndpoint {
		id := headers.Get("X-Generation-Id")
		if r.validateDecision != nil {
			return id, r.validateDecision(body)
		}
		return id, nil
	}
	obj, err := decodeObject(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf")))
	if err != nil {
		return "", failure("api.invalid_response", err)
	}
	pq := x.client.options.SigningAlgo.isMLDSA()
	if r.endpoint == embeddingsEndpoint {
		if data, ok := obj["data"].([]any); !ok || len(data) == 0 {
			return "", invalidEmbeddingResponse()
		}
		if !pq {
			return embeddingReceiptID(obj)
		}
	}
	id, _ := obj["id"].(string)
	if pq && r.endpoint.headerReceipt && x.encryption == nil {
		id = headers.Get("Inference-Id")
	}
	if x.encryption != nil && x.encryption.pq != nil && !validPQLookupID(id) {
		return "", invalidCiphertext()
	}
	if id == "" || pq && strings.TrimSpace(id) == "" {
		return "", failure("api.invalid_response", nil)
	}
	return id, nil
}

func (x *exchange) captureStream(source io.ReadCloser) io.ReadCloser {
	receipt := x.streamReceipt()
	capture := &captureReader{ReadCloser: source, enabled: receipt != nil}
	identity := streamIdentity{endpoint: x.input.endpoint, encryptedPQ: x.encryption != nil && x.encryption.pq != nil}
	ctx := x.input.original.Context()
	events := &sseReader{
		source:     capture,
		reader:     bufio.NewReader(capture),
		terminal:   func() bool { return identity.terminal },
		requestErr: ctx.Err,
	}
	events.observe = func(fields sseFields) error {
		err := identity.observe(fields)
		if err == nil {
			return receipt.reserve(identity.id)
		}
		if err != errProviderEvent {
			return err
		}
		// Return the provider event first, then fail the next read.
		events.pendingErr = failure("api.invalid_response", nil)
		// An upstream SDK may stop at the error event without reading again.
		receipt.fail(events.pendingErr)
		events.Close()
		return nil
	}
	var finish func() error
	if p := x.encryption; p != nil {
		events.decrypt, finish = p.newSSEDecryptor()
		events.strictTail = p.version == E2EEVersion4
	}
	events.finish = func() error {
		if finish != nil {
			if err := finish(); err != nil {
				return err
			}
		}
		if identity.id == "" || identity.endpoint == messagesEndpoint && !identity.terminal {
			return failure("api.invalid_response", nil)
		}
		return nil
	}
	return receipt.watch(ctx, events, capture)
}

// Reserve the ID on its first event, so concurrent calls cannot replace it.
// The receipt expires from completion, regardless of the duration of the stream.
type streamReceipt struct {
	client     *inference
	generation uint64
	record     *responseRecord
	id         string
	done       sync.Once
}

func (x *exchange) newResponseRecord() *responseRecord {
	capture := &responseCapture{request: x.body, algo: x.client.options.SigningAlgo}
	if x.encryption != nil && x.encryption.pq != nil {
		capture.original = x.encryption.ResponseContext()
	}
	if x.session == nil {
		capture.modelKey = x.modelKey
		capture.modelKeyMode = x.client.options.ModelKeyMode
		capture.requireGatewaySigner = x.input.endpoint.requireGatewaySigner || capture.algo.isMLDSA() && x.encryption == nil
	}
	return &responseRecord{responseCapture: capture, binding: x.bindReceipt()}
}

func (x *exchange) streamReceipt() *streamReceipt {
	if !x.client.retainResponse() {
		return nil
	}
	record := x.newResponseRecord()
	record.ready = make(chan struct{})
	return &streamReceipt{client: x.client, generation: x.input.generation, record: record}
}

func (s *streamReceipt) watch(ctx context.Context, events *sseReader, capture *captureReader) io.ReadCloser {
	if s == nil {
		return events
	}
	stop := context.AfterFunc(ctx, func() { s.fail(ctx.Err()) })
	events.onEnd = func(err error) {
		stop()
		if err == nil || err == io.EOF {
			s.resolve(capture.body.Bytes(), nil)
		} else {
			s.fail(err)
		}
	}
	return &cancelBody{ReadCloser: events, cancel: func() { stop(); s.fail(io.ErrUnexpectedEOF) }}
}

func (s *streamReceipt) reserve(id string) error {
	if s == nil || id == "" || s.id != "" {
		return nil
	}
	s.id = id
	return s.client.storeResponse(id, s.generation, s.record)
}

func (s *streamReceipt) fail(err error) {
	var sdk *Error
	if !errors.As(err, &sdk) {
		err = &Error{Code: "api.transport_failed", Retryable: true, Cause: err}
	}
	s.resolve(nil, err)
}

func (s *streamReceipt) resolve(body []byte, err error) {
	if s == nil {
		return
	}
	s.done.Do(func() {
		r := s.record
		r.bodyErr = err
		if err != nil {
			r.binding = nil
			r.request = nil
		}
		r.response = body
		if s.client.standalone == nil {
			s.client.mu.Lock()
			r.expires = time.Now().Add(s.client.responseTTL)
			s.client.mu.Unlock()
		}
		close(r.ready)
	})
}
