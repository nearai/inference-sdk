package nearai

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cloudflare/circl/hpke"
	"github.com/cloudflare/circl/kem"
	"golang.org/x/crypto/hkdf"
)

// Server framing is deliberately separate from production encoders/decoders.
func serverInt(n int) []byte {
	if n < 64 {
		return []byte{byte(n)}
	}
	if n < 16384 {
		return []byte{byte(n>>8) | 64, byte(n)}
	}
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, uint32(n)|0x80000000)
	return b
}
func serverVector(b []byte) []byte { return append(serverInt(len(b)), b...) }
func serverReadInt(t *testing.T, r *bytes.Reader) int {
	t.Helper()
	first, e := r.ReadByte()
	if e != nil {
		t.Error(e)
		return 0
	}
	size := 1 << (first >> 6)
	n := int(first & 63)
	for i := 1; i < size; i++ {
		b, e := r.ReadByte()
		if e != nil {
			t.Error(e)
			return 0
		}
		n = n<<8 | int(b)
	}
	return n
}
func serverReadVector(t *testing.T, r *bytes.Reader) []byte {
	t.Helper()
	b := make([]byte, serverReadInt(t, r))
	if _, e := io.ReadFull(r, b); e != nil {
		t.Error(e)
		return nil
	}
	return b
}

type testOHTTPRelay struct {
	config []byte
	key    kem.PrivateKey
}

func newTestOHTTPRelay(t *testing.T) testOHTTPRelay {
	t.Helper()
	pub, priv, err := hpke.KEM_X25519_HKDF_SHA256.Scheme().GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	public, _ := pub.MarshalBinary()
	config := append([]byte{1, 0, 32}, public...)
	config = append(config, 0, 4, 0, 1, 0, 1)
	return testOHTTPRelay{config, priv}
}

type testOHTTPExchange struct {
	opener hpke.Opener
	enc    []byte
}

func (relay testOHTTPRelay) open(t *testing.T, wire []byte) (*http.Request, *testOHTTPExchange) {
	t.Helper()
	if len(wire) < 39 {
		t.Error("short OHTTP request")
		return nil, nil
	}
	header, enc := wire[:7], wire[7:39]
	suite := hpke.NewSuite(hpke.KEM_X25519_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES128GCM)
	receiver, err := suite.NewReceiver(relay.key, append([]byte("message/bhttp chunked request\x00"), header...))
	if err != nil {
		t.Error(err)
		return nil, nil
	}
	opener, err := receiver.Setup(enc)
	if err != nil {
		t.Error(err)
		return nil, nil
	}
	reader := bytes.NewReader(wire[39:])
	var plain []byte
	for {
		size := serverReadInt(t, reader)
		var aad []byte
		if size == 0 {
			size = reader.Len()
			aad = []byte("final")
		}
		chunk := make([]byte, size)
		if _, err := io.ReadFull(reader, chunk); err != nil {
			t.Error(err)
			return nil, nil
		}
		decoded, err := opener.Open(chunk, aad)
		if err != nil {
			t.Error(err)
			return nil, nil
		}
		plain = append(plain, decoded...)
		if aad != nil {
			break
		}
	}
	return readInnerRequest(t, plain), &testOHTTPExchange{opener, enc}
}

func readInnerRequest(t *testing.T, plain []byte) *http.Request {
	t.Helper()
	message := bytes.NewReader(plain)
	if serverReadInt(t, message) != 0 {
		t.Error("unexpected framing")
		return nil
	}
	method := string(serverReadVector(t, message))
	scheme := string(serverReadVector(t, message))
	authority := string(serverReadVector(t, message))
	path := string(serverReadVector(t, message))
	fields := bytes.NewReader(serverReadVector(t, message))
	headers := http.Header{}
	for fields.Len() > 0 {
		name := string(serverReadVector(t, fields))
		if name != strings.ToLower(name) {
			t.Errorf("expected lowercase BHTTP header, got %q", name)
		}
		headers.Add(name, string(serverReadVector(t, fields)))
	}
	body := serverReadVector(t, message)
	request := httptest.NewRequest(method, scheme+"://"+authority+path, bytes.NewReader(body))
	request.Header = headers
	return request
}

func (exchange *testOHTTPExchange) seal(t *testing.T, plaintext []byte, fault string) []byte {
	t.Helper()
	responseNonce := make([]byte, 16)
	if _, err := rand.Read(responseNonce); err != nil {
		t.Error(err)
		return nil
	}
	salt := append(append([]byte{}, exchange.enc...), responseNonce...)
	mac := hmac.New(sha256.New, salt)
	mac.Write(exchange.opener.Export([]byte("message/bhttp chunked response"), 16))
	prk := mac.Sum(nil)
	key, nonce := make([]byte, 16), make([]byte, 12)
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, prk, []byte("key")), key); err != nil {
		t.Error(err)
		return nil
	}
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, prk, []byte("nonce")), nonce); err != nil {
		t.Error(err)
		return nil
	}
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	first := aead.Seal(nil, nonce, plaintext, nil)
	response := append(responseNonce, serverInt(len(first))...)
	response = append(response, first...)
	if fault != "omit final" {
		nonce[11] ^= 1
		final := aead.Seal(nil, nonce, nil, []byte("final"))
		if fault == "corrupt final" {
			final[0] ^= 1
		}
		response = append(response, 0)
		response = append(response, final...)
	}
	if fault == "truncate" {
		response = response[:len(response)-1]
	}
	return response
}

func testBHTTPResponse(framing byte, status, informational int, fields, reply []byte) []byte {
	plaintext := []byte{framing}
	for i := 0; i < informational; i++ {
		plaintext = append(plaintext, serverInt(103)...)
		plaintext = append(plaintext, 0)
	}
	plaintext = append(plaintext, serverInt(status)...)
	if framing == 1 {
		plaintext = append(plaintext, serverVector(fields)...)
	} else {
		plaintext = append(plaintext, fields...)
		plaintext = append(plaintext, 0)
	}
	plaintext = append(plaintext, serverVector(reply)...)
	if framing == 3 && len(reply) > 0 {
		plaintext = append(plaintext, 0)
	}
	plaintext = append(plaintext, 0)
	return plaintext
}

// Wrap the existing signed evidence fixture with a real OHTTP request/response exchange.
func testOHTTPHandler(t *testing.T, cloud *fakeCloud, inner http.Handler, truncateFinal bool) http.Handler {
	t.Helper()
	relay := newTestOHTTPRelay(t)
	config := relay.config
	cloud.ohttp = &OHTTPAttestation{
		SigningAlgo: Ed25519,
		SigningKey:  hex.EncodeToString(cloud.priv.Public().(ed25519.PublicKey)),
		KeyConfig:   hex.EncodeToString(config),
		Signature:   hex.EncodeToString(ed25519.Sign(cloud.priv, config)),
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ohttp" {
			inner.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("X-Key-Mode") != "" {
			t.Error("key mode exposed outside OHTTP")
		}
		wire, err := io.ReadAll(r.Body)
		if err != nil || len(wire) < 39 {
			t.Error("invalid OHTTP request")
			return
		}
		request, exchange := relay.open(t, wire)
		if exchange == nil || request == nil {
			return
		}
		result := httptest.NewRecorder()
		inner.ServeHTTP(result, request)

		mediaType := result.Header().Get("Content-Type")
		responseFields := append(serverVector([]byte("content-type")), serverVector([]byte(mediaType))...)
		framing := byte(1)
		if mediaType == "text/event-stream" {
			framing = 3
		}
		plaintext := testBHTTPResponse(framing, result.Code, 0, responseFields, result.Body.Bytes())
		fault := ""
		if truncateFinal {
			fault = "truncate"
		}
		w.Header().Set("Content-Type", "message/ohttp-chunked-res")
		w.Write(exchange.seal(t, plaintext, fault))
	})
}
