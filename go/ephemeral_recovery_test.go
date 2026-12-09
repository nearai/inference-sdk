package nearai

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/cloudflare/circl/hpke"
	"golang.org/x/crypto/hkdf"
)

// Wrap the existing signed evidence fixture with a real OHTTP request/response exchange.
func ephemeralOHTTPHandler(t *testing.T, cloud *fakeCloud, inner http.Handler) http.Handler {
	t.Helper()
	pub, priv, err := hpke.KEM_X25519_HKDF_SHA256.Scheme().GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	public, _ := pub.MarshalBinary()
	config := append([]byte{1, 0, 32}, public...)
	config = append(config, 0, 4, 0, 1, 0, 1)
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
		header, enc := wire[:7], wire[7:39]
		suite := hpke.NewSuite(hpke.KEM_X25519_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES128GCM)
		receiver, err := suite.NewReceiver(priv, append([]byte("message/bhttp chunked request\x00"), header...))
		if err != nil {
			t.Error(err)
			return
		}
		opener, err := receiver.Setup(enc)
		if err != nil {
			t.Error(err)
			return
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
				return
			}
			decoded, err := opener.Open(chunk, aad)
			if err != nil {
				t.Error(err)
				return
			}
			plain = append(plain, decoded...)
			if aad != nil {
				break
			}
		}
		message := bytes.NewReader(plain)
		if serverReadInt(t, message) != 0 {
			t.Error("unexpected framing")
			return
		}
		method := string(serverReadVector(t, message))
		scheme := string(serverReadVector(t, message))
		authority := string(serverReadVector(t, message))
		path := string(serverReadVector(t, message))
		fields := bytes.NewReader(serverReadVector(t, message))
		headers := http.Header{}
		for fields.Len() > 0 {
			headers.Add(string(serverReadVector(t, fields)), string(serverReadVector(t, fields)))
		}
		body := serverReadVector(t, message)
		request := httptest.NewRequest(method, scheme+"://"+authority+path, bytes.NewReader(body))
		request.Header = headers
		result := httptest.NewRecorder()
		inner.ServeHTTP(result, request)

		responseFields := append(serverVector([]byte("content-type")), serverVector([]byte("application/json"))...)
		plaintext := append([]byte{1}, serverInt(result.Code)...)
		plaintext = append(plaintext, serverVector(responseFields)...)
		plaintext = append(plaintext, serverVector(result.Body.Bytes())...)
		plaintext = append(plaintext, 0)
		responseNonce := make([]byte, 16)
		if _, err := rand.Read(responseNonce); err != nil {
			t.Error(err)
			return
		}
		salt := append(append([]byte{}, enc...), responseNonce...)
		mac := hmac.New(sha256.New, salt)
		mac.Write(opener.Export([]byte("message/bhttp chunked response"), 16))
		prk := mac.Sum(nil)
		key, nonce := make([]byte, 16), make([]byte, 12)
		if _, err := io.ReadFull(hkdf.Expand(sha256.New, prk, []byte("key")), key); err != nil {
			t.Error(err)
			return
		}
		if _, err := io.ReadFull(hkdf.Expand(sha256.New, prk, []byte("nonce")), nonce); err != nil {
			t.Error(err)
			return
		}
		block, _ := aes.NewCipher(key)
		aead, _ := cipher.NewGCM(block)
		first := aead.Seal(nil, nonce, plaintext, nil)
		response := append(responseNonce, serverInt(len(first))...)
		response = append(response, first...)
		nonce[11] ^= 1
		response = append(response, 0)
		response = append(response, aead.Seal(nil, nonce, nil, []byte("final"))...)
		w.Header().Set("Content-Type", "message/ohttp-chunked-res")
		w.Write(response)
	})
}

func TestEphemeralRecoveryWithStreamingAndOHTTP(t *testing.T) {
	for _, status := range []int{409, 429, 503} {
		for _, streaming := range []bool{false, true} {
			for _, oblivious := range []bool{false, true} {
				t.Run(fmt.Sprintf("%d/stream=%t/ohttp=%t", status, streaming, oblivious), func(t *testing.T) {
					cloud := newFakeCloud(t)
					cloud.tee = true
					var submitted atomic.Int32
					var handler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.URL.Path != "/v1/chat/completions" {
							cloud.ServeHTTP(w, r)
							return
						}
						if r.Header.Get("X-Key-Mode") != "ephemeral" {
							t.Error("missing inner key mode")
						}
						submitted.Add(1)
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(status)
						w.Write([]byte(`{"error":{"code":"stale_model_key"}}`))
					})
					if oblivious {
						handler = ephemeralOHTTPHandler(t, cloud, handler)
					}
					client, server := fakeClient(t, handler, func(o *InferenceOptions) {
						o.E2EE = true
						o.E2EEVersion = E2EEVersion4
						o.ModelKeyMode = "ephemeral"
						o.OHTTP = oblivious
					})
					for attempt := int32(1); attempt <= 2; attempt++ {
						params := chatRequest()
						params["stream"] = streaming
						body, _ := json.Marshal(params)
						request, _ := http.NewRequest(http.MethodPost, server.URL+"/v1/chat/completions", bytes.NewReader(body))
						response, err := client.RoundTrip(request)
						if err != nil {
							t.Fatal(err)
						}
						io.Copy(io.Discard, response.Body)
						response.Body.Close()
						if response.StatusCode != status {
							t.Fatalf("status: %d", response.StatusCode)
						}
						if submitted.Load() != attempt || cloud.modelReports.Load() != attempt {
							t.Fatal("expected fresh evidence and exactly one dispatch per caller request")
						}
					}
				})
			}
		}
	}
}
