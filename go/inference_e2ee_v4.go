package nearai

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"math"
	"strconv"
	"strings"
)

const (
	e2eeV4RequestDomain      = "nearai-e2ee-request-v4"
	e2eeV4ResponseKeyDomain  = "nearai-e2ee-response-key-v4"
	e2eeV4ResponseDomain     = "nearai-e2ee-response-v4"
	e2eeV4RequestMinPadBlock = 256
	e2eeV4RespMinPadBlock    = 64
	e2eeV4RequestHeaderLen   = 1 + 8 + 16 + 4
	e2eeV4ResponseHeaderLen  = 4
	e2eeV4ResponseSaltLen    = 16
	e2eeV4AuthTagLen         = 16
	e2eeV4FrameVersion       = 4

	e2eeV4FrameKindResponse    byte = 1
	e2eeV4FrameKindStreamEvent byte = 2
	e2eeV4FrameKindStreamEnd   byte = 3
	e2eeV4FrameKindStreamAbort byte = 4
)

var e2eeV4SupportedEndpoints = []string{
	"/v1/chat/completions",
	"/v1/completions",
	"/v1/embeddings",
	"/v1/rerank",
	"/v1/score",
	"/v1/images/generations",
}

type v4Envelope struct {
	id         string
	kind       byte
	ciphertext string
}

var v4FrameKinds = map[string]byte{
	"encrypted_response": e2eeV4FrameKindResponse,
	"encrypted_event":    e2eeV4FrameKindStreamEvent,
	"encrypted_end":      e2eeV4FrameKindStreamEnd,
	"encrypted_abort":    e2eeV4FrameKindStreamAbort,
}

// A response carries exactly one ciphertext. Other fields are optional metadata.
func parseV4Envelope(body map[string]any) (v4Envelope, error) {
	var frame v4Envelope
	for name, value := range body {
		kind, encrypted := v4FrameKinds[name]
		if !encrypted {
			if !validV4Metadata(name, value) {
				return v4Envelope{}, failure("e2ee.decryption_failed", nil)
			}
			continue
		}
		ciphertext, _ := value.(string)
		if frame.ciphertext != "" || ciphertext == "" {
			return v4Envelope{}, failure("e2ee.decryption_failed", nil)
		}
		frame.kind, frame.ciphertext = kind, ciphertext
	}
	if frame.ciphertext == "" {
		return v4Envelope{}, failure("e2ee.decryption_failed", nil)
	}
	frame.id, _ = body["id"].(string)
	return frame, nil
}

func validV4Metadata(name string, value any) bool {
	switch name {
	case "id":
		id, _ := value.(string)
		return value == nil || id != ""
	case "object", "model", "service_tier":
		_, ok := value.(string)
		return value == nil || ok
	case "created":
		_, ok := parseExactInt64(value)
		return value == nil || ok
	case "usage":
		_, ok := value.(map[string]any)
		return value == nil || ok
	default:
		return false
	}
}

func e2eeV4SupportsStream(endpointPath string) bool {
	return endpointPath == "/v1/chat/completions" || endpointPath == "/v1/completions"
}

func buildV4RequestAAD(algo SigningAlgo, replyPublic, endpointPath, outerModel string, outerStream bool) ([]byte, error) {
	suite, canonical, err := canonicalReplyKey(algo, replyPublic)
	if err != nil {
		return nil, err
	}
	streamByte := byte(0)
	if outerStream {
		streamByte = 1
	}
	out := make([]byte, 0, len(e2eeV4RequestDomain)+1+len(canonical)+1+len(endpointPath)+1+len(outerModel)+2)
	out = append(out, e2eeV4RequestDomain...)
	out = append(out, suite)
	out = append(out, canonical...)
	out = append(out, 0)
	out = append(out, endpointPath...)
	out = append(out, 0)
	out = append(out, outerModel...)
	out = append(out, 0, streamByte)
	return out, nil
}

func deriveV4ResponseKey(sharedSecret, responseSalt []byte, algo SigningAlgo, replyPublic string, requestNonce [16]byte) ([]byte, error) {
	if len(sharedSecret) != 32 || len(responseSalt) != e2eeV4ResponseSaltLen {
		return nil, failure("e2ee.decryption_failed", nil)
	}
	suite, canonical, err := canonicalReplyKey(algo, replyPublic)
	if err != nil {
		return nil, err
	}
	info := make([]byte, 0, len(e2eeV4ResponseKeyDomain)+1+len(canonical)+1+16)
	info = append(info, e2eeV4ResponseKeyDomain...)
	info = append(info, suite)
	info = append(info, canonical...)
	info = append(info, 0)
	info = append(info, requestNonce[:]...)
	return deriveHKDFSHA256(sharedSecret, responseSalt, info)
}

func buildV4ResponseAAD(
	algo SigningAlgo,
	replyPublic string,
	requestNonce [16]byte,
	responseSalt []byte,
	endpointPath string,
	outerStream bool,
	frameKind byte,
	chunkSeq uint64,
	isFinal bool,
) ([]byte, error) {
	if len(responseSalt) != e2eeV4ResponseSaltLen {
		return nil, failure("e2ee.decryption_failed", nil)
	}
	suite, canonical, err := canonicalReplyKey(algo, replyPublic)
	if err != nil {
		return nil, err
	}
	streamByte := byte(0)
	if outerStream {
		streamByte = 1
	}
	finalByte := byte(0)
	if isFinal {
		finalByte = 1
	}
	out := make([]byte, 0, len(e2eeV4ResponseDomain)+1+len(canonical)+1+16+1+16+1+len(endpointPath)+5+8+1)
	out = append(out, e2eeV4ResponseDomain...)
	out = append(out, suite)
	out = append(out, canonical...)
	out = append(out, 0)
	out = append(out, requestNonce[:]...)
	out = append(out, 0)
	out = append(out, responseSalt...)
	out = append(out, 0)
	out = append(out, endpointPath...)
	out = append(out, 0, streamByte, 0, frameKind, 0)
	out = binary.BigEndian.AppendUint64(out, chunkSeq)
	out = append(out, finalByte)
	return out, nil
}

// Keep authenticated JSON for delivery. Parse a separate view for protocol checks.
type v4Payload struct {
	fields map[string]any
	raw    []byte
}

func decryptV4Payload(
	ciphertext string,
	algo SigningAlgo,
	replyPublic string,
	sharedSecret []byte,
	requestNonce [16]byte,
	endpointPath string,
	outerStream bool,
	frameKind byte,
	chunkSeq uint64,
	isFinal bool,
	expectedSalt *[16]byte,
) (*v4Payload, [16]byte, error) {
	var salt [16]byte
	if ciphertext == "" {
		return nil, salt, failure("e2ee.decryption_failed", nil)
	}
	blob, err := unhex(ciphertext)
	if err != nil {
		return nil, salt, failure("e2ee.decryption_failed", err)
	}
	if len(blob) < e2eeV4ResponseSaltLen {
		return nil, salt, failure("e2ee.decryption_failed", nil)
	}
	copy(salt[:], blob[:e2eeV4ResponseSaltLen])
	if expectedSalt != nil && subtle.ConstantTimeCompare(salt[:], expectedSalt[:]) != 1 {
		return nil, salt, failure("e2ee.decryption_failed", nil)
	}
	respKey, err := deriveV4ResponseKey(sharedSecret, salt[:], algo, replyPublic, requestNonce)
	if err != nil {
		return nil, salt, failure("e2ee.decryption_failed", err)
	}
	aad, err := buildV4ResponseAAD(algo, replyPublic, requestNonce, salt[:], endpointPath, outerStream, frameKind, chunkSeq, isFinal)
	if err != nil {
		return nil, salt, failure("e2ee.decryption_failed", err)
	}
	aead, err := symmetricAEAD(algo, respKey)
	if err != nil {
		return nil, salt, failure("e2ee.decryption_failed", err)
	}
	headerLen := e2eeV4ResponseSaltLen + aead.NonceSize()
	if len(blob) < headerLen+aead.Overhead() {
		return nil, salt, failure("e2ee.decryption_failed", nil)
	}
	frame, err := aead.Open(nil, blob[e2eeV4ResponseSaltLen:headerLen], blob[headerLen:], aad)
	if err != nil {
		return nil, salt, failure("e2ee.decryption_failed", err)
	}
	innerBytes, err := decodeV4ResponseFrame(frame)
	if err != nil {
		return nil, salt, err
	}
	innerBytes = bytes.TrimPrefix(innerBytes, []byte("\ufeff"))
	obj, err := decodeObject(innerBytes)
	if err != nil {
		return nil, salt, failure("e2ee.decryption_failed", err)
	}
	return &v4Payload{fields: obj, raw: innerBytes}, salt, nil
}

func decryptV4Response(
	body map[string]any,
	algo SigningAlgo,
	replyPublic string,
	sharedSecret []byte,
	requestNonce [16]byte,
	endpointPath string,
) ([]byte, error) {
	frame, err := parseV4Envelope(body)
	if err != nil {
		return nil, err
	}
	if frame.kind != e2eeV4FrameKindResponse {
		return nil, failure("e2ee.decryption_failed", nil)
	}
	payload, _, err := decryptV4Payload(
		frame.ciphertext,
		algo,
		replyPublic,
		sharedSecret,
		requestNonce,
		endpointPath,
		false,
		e2eeV4FrameKindResponse,
		0,
		true,
		nil,
	)
	if err != nil {
		return nil, err
	}
	if frame.id != "" && payload.fields["id"] != frame.id {
		return nil, failure("e2ee.decryption_failed", nil)
	}
	return payload.raw, nil
}

func parseExactInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		s := n.String()
		if s == "" || strings.ContainsAny(s, ".eE+") {
			return 0, false
		}
		i, err := strconv.ParseInt(s, 10, 64)
		return i, err == nil
	case int:
		return int64(n), true
	case int64:
		return n, true
	case uint64:
		if n > math.MaxInt64 {
			return 0, false
		}
		return int64(n), true
	default:
		return 0, false
	}
}

func parseExactUint64(v any) (uint64, bool) {
	switch n := v.(type) {
	case json.Number:
		s := n.String()
		if s == "" || strings.ContainsAny(s, ".eE+-") {
			return 0, false
		}
		u, err := strconv.ParseUint(s, 10, 64)
		return u, err == nil
	case int:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	case int64:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	case uint64:
		return n, true
	default:
		return 0, false
	}
}

func (p *PreparedE2EERequest) newSSEDecryptor() (func([]byte) ([]byte, error), func() error) {
	if p.version != E2EEVersion4 {
		return p.transformSSE, nil
	}
	stream := &v4Stream{request: p}
	return stream.decrypt, stream.finish
}

func formatV4Event(raw []byte) []byte {
	// Each line of a multi-line JSON value needs its own SSE data field.
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	return []byte("data: " + strings.ReplaceAll(text, "\n", "\ndata: ") + "\n\n")
}

type v4Stream struct {
	request    *PreparedE2EERequest
	chunkSeq   uint64
	pinnedSalt *[16]byte
	streamID   string
	endSeen    bool
	doneSeen   bool
}

func (s *v4Stream) finish() error {
	if !s.request.v4OuterStream || !s.endSeen || !s.doneSeen || s.request.pq != nil && s.chunkSeq == 0 {
		return failure("e2ee.decryption_failed", nil)
	}
	return nil
}

func (s *v4Stream) decrypt(record []byte) ([]byte, error) {
	if !s.request.v4OuterStream {
		return nil, failure("e2ee.decryption_failed", nil)
	}
	fields := parseSSEFields(record)
	if fields.event == "error" || s.request.pq != nil && !fields.complete {
		return nil, failure("e2ee.decryption_failed", nil)
	}
	// Drop unauthenticated keep-alive comments without forwarding them.
	if !fields.hasData {
		return nil, nil
	}
	if fields.data == "[DONE]" {
		if !s.endSeen {
			return nil, failure("e2ee.decryption_failed", nil)
		}
		s.doneSeen = true
		return []byte("data: [DONE]\n\n"), nil
	}
	if s.endSeen || fields.data == "" {
		return nil, failure("e2ee.decryption_failed", nil)
	}
	body, err := decodeObject([]byte(fields.data))
	if err != nil {
		return nil, failure("e2ee.decryption_failed", err)
	}
	if s.request.pq != nil {
		if id, ok := body["id"].(string); ok && strings.TrimSpace(id) == "" {
			delete(body, "id")
		}
	}
	frame, err := parseV4Envelope(body)
	if err != nil {
		return nil, err
	}
	if frame.kind == e2eeV4FrameKindResponse {
		return nil, failure("e2ee.decryption_failed", nil)
	}
	p := s.request
	final := frame.kind != e2eeV4FrameKindStreamEvent
	var payload *v4Payload
	if p.pq != nil {
		payload, err = p.pq.open(frame, s.chunkSeq)
	} else {
		var salt [16]byte
		payload, salt, err = decryptV4Payload(
			frame.ciphertext, p.key.algo, p.key.public, p.v4Shared, p.v4Nonce,
			p.v4Endpoint, true, frame.kind, s.chunkSeq, final, s.pinnedSalt,
		)
		if s.pinnedSalt == nil {
			s.pinnedSalt = &salt
		}
	}
	if err != nil {
		return nil, err
	}
	if final {
		return nil, s.terminal(frame, payload.fields)
	}
	return s.event(frame.id, payload)
}

func (s *v4Stream) event(outerID string, payload *v4Payload) ([]byte, error) {
	innerID := ""
	if rawID := payload.fields["id"]; rawID != nil {
		innerID, _ = rawID.(string)
		if innerID == "" || (s.streamID != "" && s.streamID != innerID) {
			return nil, failure("e2ee.decryption_failed", nil)
		}
		s.streamID = innerID
	}
	if outerID != "" && innerID != outerID {
		return nil, failure("e2ee.decryption_failed", nil)
	}
	s.chunkSeq++
	return formatV4Event(payload.raw), nil
}

func (s *v4Stream) terminal(frame v4Envelope, fields map[string]any) error {
	count, ok := parseExactUint64(fields["chunk_count"])
	if !ok || count != s.chunkSeq {
		return failure("e2ee.decryption_failed", nil)
	}
	if frame.id != "" && s.streamID != "" && frame.id != s.streamID {
		return failure("e2ee.decryption_failed", nil)
	}
	if frame.kind == e2eeV4FrameKindStreamEnd {
		if len(fields) != 1 {
			return failure("e2ee.decryption_failed", nil)
		}
		s.endSeen = true
		return nil
	}
	errObj, ok := fields["error"].(map[string]any)
	if len(fields) != 2 || !ok {
		return failure("e2ee.decryption_failed", nil)
	}
	return v4StreamAbort(errObj)
}

func v4StreamAbort(errObj map[string]any) error {
	providerMsg, msgOk := errObj["message"].(string)
	providerType, typeOk := errObj["type"].(string)
	codeVal, hasCode := errObj["code"]
	if !msgOk || providerMsg == "" || !typeOk || providerType == "" || !hasCode {
		return failure("e2ee.decryption_failed", nil)
	}
	providerCode := ""
	if codeVal != nil {
		switch c := codeVal.(type) {
		case string:
			providerCode = c
		default:
			i, intOk := parseExactInt64(c)
			if !intOk {
				return failure("e2ee.decryption_failed", nil)
			}
			providerCode = strconv.FormatInt(i, 10)
		}
	}
	return &Error{
		Code: "api.stream_aborted",
		Details: map[string]any{
			"providerErrorType": providerType,
			"providerErrorCode": providerCode,
			"providerMessage":   providerMsg,
		},
	}
}
