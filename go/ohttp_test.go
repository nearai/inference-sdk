package nearai

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudflare/circl/hpke"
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
		t.Fatal(e)
	}
	size := 1 << (first >> 6)
	n := int(first & 63)
	for i := 1; i < size; i++ {
		b, e := r.ReadByte()
		if e != nil {
			t.Fatal(e)
		}
		n = n<<8 | int(b)
	}
	return n
}
func serverReadVector(t *testing.T, r *bytes.Reader) []byte {
	t.Helper()
	b := make([]byte, serverReadInt(t, r))
	if _, e := io.ReadFull(r, b); e != nil {
		t.Fatal(e)
	}
	return b
}

func TestOHTTPDoesNotReplayAfterConnectionFailure(t *testing.T) {
	for _, header := range []string{"Idempotency-Key", "X-Idempotency-Key"} {
		t.Run(header, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				_, _ = io.Copy(io.Discard, r.Body)
				if r.Header.Get(header) != "completion-key" {
					t.Error("idempotency header was not forwarded")
				}
				if requests.Add(1) == 1 {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					_ = conn.Close()
					return
				}
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
			defer server.Close()
			base := &http.Transport{}
			defer base.CloseIdleConnections()
			client := &http.Client{Transport: base, Timeout: 5 * time.Second}
			warmup, err := client.Get(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			warmup.Body.Close()
			key, _, err := hpke.KEM_X25519_HKDF_SHA256.Scheme().GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			publicKey, _ := key.MarshalBinary()
			config := append(append([]byte{1, 0, 32}, publicKey...), 0, 4, 0, 1, 0, 1)
			transport, err := NewOHTTPTransport(config, server.URL, base, []string{header})
			if err != nil {
				t.Fatal(err)
			}

			var reused atomic.Bool
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
				GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused) },
			})
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/v1/chat/completions", strings.NewReader(`{"model":"test"}`))
			req.Header.Set(header, "completion-key")
			_, err = transport.RoundTrip(req)

			if !reused.Load() {
				t.Fatal("did not exercise a reused connection")
			}
			if err == nil || requests.Load() != 1 {
				t.Fatalf("requests=%d, error=%v; want one failed request", requests.Load(), err)
			}
		})
	}
}

func TestOHTTPWireRoundtripAndFinalAuthentication(t *testing.T) {
	pub, priv, err := hpke.KEM_X25519_HKDF_SHA256.Scheme().GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pubBytes, _ := pub.MarshalBinary()
	config := append([]byte{1, 0, 32}, pubBytes...)
	config = append(config, 0, 4, 0, 1, 0, 1)

	bodyFaults := []string{"corrupt final", "omit final", "truncate", "wrong length", "bad padding"}
	emptyFaults := []string{"corrupt final", "omit final", "truncate", "bad padding"}
	for _, framing := range []byte{1, 3} {
		for _, scenario := range []struct {
			name, method  string
			encoding      string
			path, fixture string
			status        int
			length        string
			empty         bool
			informational int
			faults        []string
		}{
			{name: "stream", method: "POST", status: 200, faults: bodyFaults},
			{name: "gzip", method: "POST", status: 200, encoding: "gzip"},
			{name: "brotli", method: "POST", status: 200, encoding: "br"},
			{name: "responses", method: "POST", status: 200, path: "/v1/responses", fixture: "../test-fixtures/responses/response.sse"},
			{name: "messages", method: "POST", status: 200, path: "/v1/messages", fixture: "../test-fixtures/messages/message.sse"},
			{name: "fixed-length", method: "POST", status: 200, length: "48", faults: bodyFaults},
			{name: "32 informational", method: "POST", status: 200, informational: 32},
			{name: "33 informational", method: "POST", status: 200, informational: 33},
			{name: "head", method: "HEAD", status: 200, length: "999", empty: true, faults: emptyFaults},
			{name: "204", method: "GET", status: 204, empty: true, faults: []string{"corrupt final"}},
			{name: "205", method: "GET", status: 205, empty: true, faults: []string{"corrupt final"}},
			{name: "304", method: "GET", status: 304, length: "999", empty: true, faults: []string{"corrupt final"}},
			{name: "content-length-zero", method: "GET", status: 200, length: "0", empty: true, faults: emptyFaults},
			{name: "empty-without-content-length", method: "GET", status: 200, empty: true, faults: emptyFaults},
		} {
			for _, variant := range append([]string{"ok"}, scenario.faults...) {
				t.Run(strconv.Itoa(int(framing))+"/"+scenario.name+"/"+variant, func(t *testing.T) {
					path := scenario.path
					if path == "" {
						path = "/v1/chat/completions"
					}
					reply := []byte("data: {\"id\":\"test\",\"choices\":[]}\n\ndata: [DONE]\n\n")
					if scenario.fixture != "" {
						data, err := os.ReadFile(scenario.fixture)
						if err != nil {
							t.Fatal(err)
						}
						reply = data
					}
					if scenario.empty {
						reply = nil
					}
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						wire, _ := io.ReadAll(r.Body)
						if r.URL.Path != "/ohttp" || r.Header.Get("Authorization") != "Bearer relay" ||
							r.Header.Get("X-Client-Pub-Key") != "" || r.Header.Get("X-Key-Mode") != "" {
							t.Error("outer headers or path")
						}
						if bytes.Contains(wire, []byte("sensitive")) {
							t.Error("plaintext leaked")
						}
						if len(wire) < 39 {
							t.Error("short request")
							return
						}
						header, enc := wire[:7], wire[7:39]
						suite := hpke.NewSuite(hpke.KEM_X25519_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES128GCM)
						receiver, e := suite.NewReceiver(priv, append([]byte("message/bhttp chunked request\x00"), header...))
						if e != nil {
							t.Error(e)
							return
						}
						opener, e := receiver.Setup(enc)
						if e != nil {
							t.Error(e)
							return
						}
						reader := bytes.NewReader(wire[39:])
						var plain []byte
						for {
							size := serverReadInt(t, reader)
							aad := []byte(nil)
							if size == 0 {
								size = reader.Len()
								aad = []byte("final")
							}
							chunk := make([]byte, size)
							io.ReadFull(reader, chunk)
							p, e := opener.Open(chunk, aad)
							if e != nil {
								t.Error(e)
								return
							}
							plain = append(plain, p...)
							if aad != nil {
								break
							}
						}
						bhttp := bytes.NewReader(plain)
						if serverReadInt(t, bhttp) != 0 {
							t.Error("request framing")
						}
						for _, want := range []string{scenario.method, "http", r.Host, path} {
							if got := string(serverReadVector(t, bhttp)); got != want {
								t.Errorf("%q != %q", got, want)
							}
						}
						headers := bytes.NewReader(serverReadVector(t, bhttp))
						foundClientKey, foundKeyMode := false, false
						for headers.Len() > 0 {
							name, value := string(serverReadVector(t, headers)), string(serverReadVector(t, headers))
							if strings.EqualFold(name, "Host") {
								t.Error("conflicting Host field encoded")
							}
							if name == "x-client-pub-key" && value == "private-header" {
								foundClientKey = true
							}
							if name == "x-key-mode" && value == "ephemeral" {
								foundKeyMode = true
							}
						}
						if !foundClientKey || !foundKeyMode {
							t.Error("missing inner encryption header")
						}
						if !bytes.Equal(serverReadVector(t, bhttp), []byte("sensitive")) {
							t.Error("body mismatch")
						}
						responseNonce := make([]byte, 16)
						rand.Read(responseNonce)
						salt := append(append([]byte{}, enc...), responseNonce...)
						mac := hmac.New(sha256.New, salt)
						mac.Write(opener.Export([]byte("message/bhttp chunked response"), 16))
						prk := mac.Sum(nil)
						key := make([]byte, 16)
						nonce := make([]byte, 12)
						io.ReadFull(hkdf.Expand(sha256.New, prk, []byte("key")), key)
						io.ReadFull(hkdf.Expand(sha256.New, prk, []byte("nonce")), nonce)
						block, _ := aes.NewCipher(key)
						aead, _ := cipher.NewGCM(block)
						fields := append(serverVector([]byte("content-type")), serverVector([]byte("text/event-stream"))...)
						if scenario.length != "" {
							fields = append(fields, serverVector([]byte("content-length"))...)
							fields = append(fields, serverVector([]byte(scenario.length))...)
						}
						if variant == "wrong length" {
							fields = append(fields, serverVector([]byte("content-length"))...)
							fields = append(fields, serverVector([]byte("999"))...)
						}
						plaintext := []byte{framing}
						for i := 0; i < scenario.informational; i++ {
							plaintext = append(plaintext, serverInt(103)...)
							plaintext = append(plaintext, 0)
						}
						plaintext = append(plaintext, serverInt(scenario.status)...)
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
						if variant == "bad padding" {
							plaintext = append(plaintext, 1)
						}
						first := aead.Seal(nil, nonce, plaintext, nil)
						response := append(responseNonce, serverInt(len(first))...)
						response = append(response, first...)
						if variant != "omit final" {
							nonce[11] ^= 1
							final := aead.Seal(nil, nonce, nil, []byte("final"))
							if variant == "corrupt final" {
								final[0] ^= 1
							}
							response = append(response, 0)
							response = append(response, final...)
						}
						if variant == "truncate" {
							response = response[:len(response)-1]
						}
						w.Header().Set("Content-Type", "message/ohttp-chunked-res")
						writeEncodedResponse(t, w, response, scenario.encoding)
					}))
					defer server.Close()
					transport, e := NewOHTTPTransport(config, server.URL, nil, []string{"X-Client-Pub-Key", "X-Key-Mode"})
					if e != nil {
						t.Fatal(e)
					}
					req, _ := http.NewRequest(scenario.method, server.URL+path, strings.NewReader("sensitive"))
					req.Host = "other.example"
					req.Header["Host"] = []string{"other.example"}
					req.Header["hOsT"] = []string{"another.example"}
					req.Header.Set("Authorization", "Bearer relay")
					req.Header.Set("X-Client-Pub-Key", "private-header")
					req.Header.Set("X-Key-Mode", "ephemeral")
					response, e := transport.RoundTrip(req)
					if e != nil {
						if variant == "ok" && scenario.informational <= 32 {
							t.Fatal(e)
						}
						requireCode(t, e, "ohttp.decryption_failed")
						return
					}
					defer response.Body.Close()
					if scenario.informational > 32 {
						t.Fatal("excess informational responses accepted")
					}
					if scenario.empty {
						if variant != "ok" {
							t.Fatal("unauthenticated empty response returned successfully")
						}
						if response.StatusCode != scenario.status || response.ContentLength != 0 || response.Body != http.NoBody {
							t.Fatalf("expected authenticated empty response, got status=%d length=%d body=%T", response.StatusCode, response.ContentLength, response.Body)
						}
						// Callers may inspect status and close without reading a body.
						return
					}
					var body []byte
					if scenario.name == "fixed-length" {
						body = make([]byte, len(reply))
						_, e = io.ReadFull(response.Body, body)
					} else {
						body, e = io.ReadAll(response.Body)
					}
					if variant == "ok" {
						if e != nil || !bytes.Equal(body, reply) {
							t.Fatalf("%s %v", body, e)
						}
					} else if e == nil {
						t.Fatal("invalid encrypted response accepted")
					}
				})
			}
		}
	}
}
func TestVarintBoundaries(t *testing.T) {
	for _, n := range []uint64{0, 63, 64, 16383, 16384, 1<<30 - 1, 1 << 30, 1 << 40} {
		v, e := readVarint(bufio.NewReader(bytes.NewReader(varint(n))), false)
		if e != nil || v != n {
			t.Fatalf("%d %d %v", n, v, e)
		}
	}
}

func TestBHTTPMultipleConnectionFields(t *testing.T) {
	req, err := http.NewRequest("POST", "https://example.com/chat/completions", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header = http.Header{
		"Connection":   {"Foo", "Bar"},
		"Foo":          {"first-hop-secret"},
		"Bar":          {"second-hop-secret"},
		"X-End-To-End": {"retained"},
	}
	encoded, err := encodeBHTTPRequest(req, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte("hop-secret")) || !bytes.Contains(encoded, []byte("retained")) {
		t.Fatalf("incorrect connection header filtering: %q", encoded)
	}
}
