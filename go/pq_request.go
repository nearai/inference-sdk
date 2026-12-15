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
	"regexp"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// PQClient verifies the receipt before returning any decrypted results.
// VerifyQuote must authenticate the selected report, check the TEE policy,
// and return its authenticated report data. Use a transport without retries.
type PQClient struct {
	// A nil TTL uses one hour. Zero disables caching.
	AttestationCacheTTL *time.Duration
	evidence            atomic.Pointer[pqEvidence]
	HTTP                *http.Client
	BaseURL             string
	APIKey              string
	Algorithm           string
	TLSFingerprint      []byte
	VerifyQuote         func(context.Context, json.RawMessage) ([]byte, error)
}

var errPQ = errors.New("invalid PQ v4 binding, response or receipt")
var pqLookupID = regexp.MustCompile("^[A-Za-z0-9_-]+$")

func pqDigest(b []byte) string {
	sum := sha512.Sum512(b)
	return hex.EncodeToString(sum[:])
}

func (c *PQClient) send(ctx context.Context, path string, body []byte, pin string) ([]byte, error) {
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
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
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("PQ request failed with status %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

type pqExchange struct {
	path, model string
	stream      bool
	id          [16]byte
	pin         []byte
	sender      *hpke.Sender
	salt        []byte
}

type pqEvidence struct {
	base, model, algorithm, tls string
	started                     time.Time
	nonce, body                 []byte
}

func (c *PQClient) attest(ctx context.Context, x *pqExchange) ([]byte, []byte, error) {
	ttl := time.Hour
	if c.AttestationCacheTTL != nil {
		ttl = *c.AttestationCacheTTL
	}
	cached := c.evidence.Load()
	entry := cached
	if entry == nil || entry.base != c.BaseURL || entry.model != x.model || entry.algorithm != c.Algorithm ||
		entry.tls != string(c.TLSFingerprint) || time.Since(entry.started) >= ttl {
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

		body, err := c.send(ctx, "/v1/attestation/report?"+query.Encode(), nil, "")
		if err != nil {
			return nil, nil, err
		}
		entry = &pqEvidence{
			base: c.BaseURL, model: x.model, algorithm: c.Algorithm, tls: string(c.TLSFingerprint),
			started: started, nonce: nonce, body: body,
		}
	}
	// The policy callback receives a fresh copy of the evidence on each use.
	report := bytes.Clone(entry.body)

	var wrapper struct {
		Reports []json.RawMessage `json:"model_attestations"`
	}
	if json.Unmarshal(report, &wrapper) != nil {
		return nil, nil, errPQ
	}
	if wrapper.Reports != nil {
		if len(wrapper.Reports) == 0 {
			return nil, nil, errPQ
		}
		report = wrapper.Reports[0]
	}

	var keys struct {
		Encryption string `json:"encryption_public_key"`
		Signing    string `json:"signing_public_key"`
		Address    string `json:"signing_address"`
		Profile    string `json:"signing_algo"`
		Mode       string `json:"key_mode"`
		Model      string `json:"model_name"`
	}
	if json.Unmarshal(report, &keys) != nil || keys.Profile != c.Algorithm || keys.Mode != "ephemeral" || keys.Model != x.model {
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
	data, err := c.VerifyQuote(ctx, report)
	if err != nil {
		return nil, nil, err
	}
	pin, err := VerifyPQModelBinding(c.Algorithm, x.model, encryption, signing, entry.nonce, c.TLSFingerprint, data)
	if err != nil {
		return nil, nil, err
	}
	if ttl > 0 && entry != cached {
		c.evidence.CompareAndSwap(cached, entry)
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
	field := []string{"", "encrypted_response", "encrypted_event", "encrypted_end"}[kind]

	var outer map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if !json.Valid(raw) || decoder.Decode(&outer) != nil || validateV4OuterEnvelope(outer, field) != nil {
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
	return value, nil
}

func (x *pqExchange) decode(wire []byte) ([]json.RawMessage, error) {
	if !x.stream {
		value, err := x.open(wire, 1, 0)
		if err != nil {
			return nil, err
		}
		return []json.RawMessage{value}, nil
	}
	reader := sseReader{reader: bufio.NewReader(bytes.NewReader(wire))}

	var events []json.RawMessage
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
		seq := uint64(len(events))
		if _, ok := envelope["encrypted_end"]; ok {
			terminal, err := x.open([]byte(data), 3, seq)

			var end map[string]uint64
			if err != nil || json.Unmarshal(terminal, &end) != nil || len(end) != 1 || end["chunk_count"] != seq {
				return nil, errPQ
			}
			ended = true
			continue
		}
		event, err := x.open([]byte(data), 2, seq)
		if err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	if !done || len(events) == 0 {
		return nil, errPQ
	}
	return events, nil
}

// Request returns one JSON object or the ordered SSE events after verification.
func (c *PQClient) Request(ctx context.Context, path string, raw json.RawMessage) ([]json.RawMessage, error) {
	endpoint, err := resolveV4EndpointPath(path)
	if err != nil || endpoint != path || c.HTTP == nil || c.VerifyQuote == nil || !utf8.Valid(raw) {
		return nil, errPQ
	}
	params := mldsa.MLDSA65()
	if c.Algorithm == "ml-dsa-87" {
		params = mldsa.MLDSA87()
	} else if c.Algorithm != "ml-dsa-65" {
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
	encryption, signing, err := c.attest(ctx, &x)
	if err != nil {
		return nil, err
	}
	public, err := mldsa.NewPublicKey(params, signing)
	if err != nil {
		return nil, err
	}
	body, err := x.seal(raw, encryption)
	if err != nil {
		return nil, err
	}

	wire, err := c.send(ctx, path, body, hex.EncodeToString(x.pin))
	if err != nil {
		c.evidence.Store(nil)
		return nil, err
	}
	values, err := x.decode(wire)
	if err != nil {
		return nil, err
	}

	var first struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(values[0], &first) != nil || !pqLookupID.MatchString(first.ID) {
		return nil, errPQ
	}
	response, err := c.send(ctx, "/v1/signature/"+first.ID+"?signing_algo="+c.Algorithm, nil, "")
	if err != nil {
		return nil, err
	}

	var receipt struct {
		Algorithm string `json:"signing_algo"`
		Address   string `json:"signing_address"`
		Text      string `json:"text"`
		Signature string `json:"signature"`
	}
	if json.Unmarshal(response, &receipt) != nil || receipt.Algorithm != c.Algorithm || receipt.Address != pqDigest(signing) {
		return nil, errPQ
	}

	expected := []any{"nearai-e2ee-receipt-v1", c.Algorithm, receipt.Address, hex.EncodeToString(x.pin[1:]), hex.EncodeToString(x.id[:]), path, x.model, x.stream, "success", pqDigest(body), pqDigest(wire)}

	var fields []any
	if json.Unmarshal([]byte(receipt.Text), &fields) != nil || len(fields) != len(expected) {
		return nil, errPQ
	}
	for i, v := range expected {
		if fields[i] != v {
			return nil, errPQ
		}
	}
	signature, err := hex.DecodeString(receipt.Signature)
	if err != nil || mldsa.Verify(public, []byte(receipt.Text), signature, nil) != nil {
		return nil, errPQ
	}
	return values, nil
}
