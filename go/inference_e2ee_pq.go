package nearai

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"time"
)

func invalidCiphertext() error { return failure("e2ee.decryption_failed", nil) }

var pqLookupID = regexp.MustCompile("^[-A-Za-z0-9_.:]{1,255}$")

func validPQLookupID(id string) bool {
	return pqLookupID.MatchString(id) && id != "." && id != ".."
}

type pqExchange struct {
	path, model string
	stream      bool
	id          [16]byte
	pin         []byte
	sender      *hpke.Sender
	salt        []byte
}

func prepareXWingRequest(req *http.Request, path string, key ModelKey, raw []byte, model string, stream bool) (*PreparedE2EERequest, error) {
	encryption, err := hex.DecodeString(key.EncryptionPublicKey)
	if err != nil {
		return nil, invalidOption("ModelKey", "invalid_hex")
	}
	signing, err := hex.DecodeString(key.PublicKey)
	if err != nil {
		return nil, invalidOption("ModelKey", "invalid_hex")
	}
	_, pin, err := modelBinding(string(key.SigningAlgo), model, encryption, signing)
	if err != nil || key.ModelKeyID != "" && key.ModelKeyID != hex.EncodeToString(pin) {
		return nil, failure("e2ee.model_public_key_invalid", err)
	}
	x := &pqExchange{path: path, model: model, stream: stream, pin: pin}
	encoded, err := x.seal(raw, encryption)
	if err != nil {
		return nil, failure("e2ee.model_public_key_invalid", err)
	}
	r := encryptedRequest(req, encoded)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Encryption-Version", "4")
	r.Header.Set("X-Signing-Algo", string(key.SigningAlgo))
	r.Header.Set("X-Key-Mode", "ephemeral")
	r.Header.Set(NoAliasingHeader, "true")
	r.Header.Set("X-Model-Pub-Key", hex.EncodeToString(pin))
	return &PreparedE2EERequest{
		Request: r, version: E2EEVersion4, pq: x,
		v4Nonce: x.id, v4Endpoint: path, v4OuterStream: stream,
	}, nil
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

func (x *pqExchange) open(envelope v4Envelope, seq uint64) (*v4Payload, error) {
	kind, encoded := envelope.kind, envelope.ciphertext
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
	frame, err := gcm.Open(nil, iv, blob[16:], append(aad, pqFlag(kind != e2eeV4FrameKindStreamEvent)))
	if err != nil {
		return nil, invalidCiphertext()
	}
	value, err := decodeV4ResponseFrame(frame)
	if err != nil {
		return nil, invalidCiphertext()
	}

	fields, err := decodeObject(value)
	if err != nil {
		return nil, invalidCiphertext()
	}
	if x.stream && kind == e2eeV4FrameKindStreamEvent {
		// A provider may start a stream with an unassigned ID.
		if id, ok := fields["id"].(string); ok && strings.TrimSpace(id) == "" {
			delete(fields, "id")
		}
	}
	return &v4Payload{fields: fields, raw: value}, nil
}
