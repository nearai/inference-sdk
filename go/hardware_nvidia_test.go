package nearai

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	jwt "github.com/golang-jwt/jwt/v5"
)

func TestGPUVerifiesSignedVerdictAndNonce(t *testing.T) {
	const jwksURI = "/keys?route=keys"
	const nrasURI = "/proxy/nras/v3/attest/gpu?route=gpu%2Fv3"
	key, e := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	a, q, _ := attestationFixture(t, Ed25519)
	n := a.Nonce
	jwksFor := func(kid string) []byte {
		return fixtureJSON(t, map[string]any{"keys": []any{map[string]any{
			"kty": "EC", "crv": "P-384", "kid": kid, "alg": "ES384",
			"x": base64.RawURLEncoding.EncodeToString(key.X.FillBytes(make([]byte, 48))),
			"y": base64.RawURLEncoding.EncodeToString(key.Y.FillBytes(make([]byte, 48))),
		}}})
	}
	jwks, rotated := jwksFor("test"), jwksFor("rotated")
	for _, variant := range []string{
		"ok", "expiry", "cold rotation", "rotated", "still missing", "unknown kid",
		"wrong nonce", "missing nonce", "prefixed nonce", "rejected", "non-boolean verdict",
		"expired", "future iat", "future nbf", "missing nbf", "wrong issuer", "wrong signature", "malformed token",
	} {
		run := func(t *testing.T) {
			claims := jwt.MapClaims{
				"iss":                         "https://nras.attestation.nvidia.com",
				"iat":                         time.Now().Unix() - 1,
				"nbf":                         time.Now().Unix() - 1,
				"exp":                         time.Now().Unix() + 60,
				"eat_nonce":                   n,
				"x-nvidia-overall-att-result": true,
			}
			reason := "invalid_claims"
			switch variant {
			case "missing nonce":
				delete(claims, "eat_nonce")
			case "prefixed nonce":
				claims["eat_nonce"] = "0x" + n
			case "future iat", "future nbf":
				claims[strings.TrimPrefix(variant, "future ")] = time.Now().Unix() + 30
				reason = "not_yet_valid"
			case "non-boolean verdict":
				claims["x-nvidia-overall-att-result"] = "PASS"
			case "wrong signature":
				reason = "invalid_signature"
			case "wrong nonce":
				reason = "nonce_mismatch"
				claims["eat_nonce"] = strings.Repeat("22", 32)
			case "rejected":
				claims["x-nvidia-overall-att-result"] = false
			case "expired":
				reason = "expired"
				claims["exp"] = time.Now().Unix() - 2
			case "wrong issuer":
				claims["iss"] = "attacker"
			case "missing nbf":
				delete(claims, "nbf")
			}
			token := jwt.NewWithClaims(jwt.SigningMethodES384, claims)
			token.Header["kid"] = "test"
			if variant == "unknown kid" {
				token.Header["kid"] = "other"
			}
			signingKey := key
			if variant == "wrong signature" {
				signingKey, e = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
				if e != nil {
					t.Fatal(e)
				}
			}
			signed, e := token.SignedString(signingKey)
			if e != nil {
				t.Fatal(e)
			}
			if variant == "malformed token" {
				signed = "not-a-jwt"
			}
			if variant == "ok" {
				payload := `{"nonce":"` + n + `","evidence":"a"}`
				a.NvidiaPayload = &payload
				collateral := ModelCollateral{CPU: localFixtureQuote{q}, GPU: &NvidiaCollateral{RequestPayload: payload, AttestationJWT: signed, TrustedJWKS: jwks}}
				result, err := VerifyModelAttestation(t.Context(), a, ClientBinding{Nonce: n}, ModelVerificationOptions{Collateral: &collateral, Policy: ModelVerificationPolicy{RequireGPUEvidence: true}})
				if err != nil || result.GPUEvidence != "verified" {
					t.Fatalf("local GPU status %s: %v", result.GPUEvidence, err)
				}
				payload = `{"nonce":"` + n + `","evidence":"b"}`
				_, err = VerifyModelAttestation(t.Context(), a, ClientBinding{Nonce: n}, ModelVerificationOptions{Collateral: &collateral})
				requireCode(t, err, "input.invalid")
			}
			token.Header["kid"] = "rotated"
			next, err := token.SignedString(key)
			if err != nil {
				t.Fatal(err)
			}
			cold := variant == "cold rotation" || variant == "unknown kid"
			firstKeys := make(chan struct{})
			var posts, gets atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				expectedURI := jwksURI
				if r.Method == "POST" {
					posts.Add(1)
					expectedURI = nrasURI
				} else {
					gets.Add(1)
				}
				if r.URL.RequestURI() != expectedURI {
					t.Errorf("request URI = %s, want %s", r.URL.RequestURI(), expectedURI)
				}
				if r.Method == "POST" {
					verdict := signed
					if cold {
						select {
						case <-firstKeys:
						case <-r.Context().Done():
							return
						}
					}
					if variant == "cold rotation" || (posts.Load() > 1 && (variant == "rotated" || variant == "still missing")) {
						verdict = next
					}
					json.NewEncoder(w).Encode([]any{[]any{"JWT", verdict}, map[string]any{}})
				} else {
					if cold && gets.Load() == 1 {
						defer close(firstKeys)
					}
					if gets.Load() > 1 && (variant == "rotated" || variant == "cold rotation") {
						w.Write(rotated)
					} else {
						w.Write(jwks)
					}
				}
			})
			if variant == "expiry" || variant == "rotated" {
				keysStarted := make(chan struct{})
				releaseRotation := make(chan struct{})
				transport := gpuTestTransport(func(r *http.Request) (*http.Response, error) {
					if r.Method == "GET" && gets.Load() == 0 {
						close(keysStarted)
					}
					if variant == "rotated" && r.Method == "GET" && gets.Load() > 0 {
						<-releaseRotation
					}
					if r.Method == "POST" {
						<-keysStarted
						if variant == "expiry" && posts.Load() == 2 {
							time.Sleep(1600 * time.Millisecond)
						}
					}
					w := httptest.NewRecorder()
					handler.ServeHTTP(w, r)
					return w.Result(), nil
				})
				verify := CreateDefaultNVIDIAGPUVerifier(DefaultNVIDIAGPUVerifierOptions{
					NRASURL:    "https://example.com" + nrasURI,
					JWKSURL:    "https://example.com" + jwksURI,
					HTTPClient: &http.Client{Transport: transport},
				})
				if variant == "rotated" {
					payload := `{"nonce":"` + n + `"}`
					if err := verify(t.Context(), payload); err != nil {
						t.Fatal(err)
					}
					results := make(chan error, 2)
					for range 2 {
						go func() { results <- verify(t.Context(), payload) }()
					}
					synctest.Wait()
					close(releaseRotation)
					for range 2 {
						if err := <-results; err != nil {
							t.Fatal(err)
						}
					}
					if posts.Load() != 3 || gets.Load() != 2 {
						t.Fatalf("rotation: got %d POSTs, %d GETs", posts.Load(), gets.Load())
					}
					return
				}
				for i, count := range []int32{1, 1, 2} {
					if i == 1 {
						time.Sleep(29900 * time.Millisecond)
					}
					if err := verify(t.Context(), `{"nonce":"`+n+`"}`); err != nil {
						t.Fatal(err)
					}
					if posts.Load() != int32(i+1) || gets.Load() != count {
						t.Fatalf("got %d POSTs, %d GETs", posts.Load(), gets.Load())
					}
				}
				return
			}
			server := httptest.NewServer(handler)
			defer server.Close()
			verifier := CreateDefaultNVIDIAGPUVerifier(DefaultNVIDIAGPUVerifierOptions{
				NRASURL: server.URL + nrasURI,
				JWKSURL: server.URL + jwksURI,
			})
			e = verifier(context.Background(), `{"nonce":"`+n+`"}`)
			code := "gpu.jwt_verification_failed"
			if variant == "rejected" {
				code = "gpu.attestation_rejected"
			}
			if cold || variant == "still missing" {
				wantPosts := int32(1)
				if variant == "still missing" {
					if e != nil {
						t.Fatal(e)
					}
					e = verifier(t.Context(), `{"nonce":"`+n+`"}`)
					wantPosts++
				}
				if variant == "cold rotation" {
					if e != nil {
						t.Fatal(e)
					}
				} else {
					var sdk *Error
					if !errors.As(e, &sdk) || sdk.Code != code || sdk.Details["reason"] != "key_not_found" || sdk.Retryable {
						t.Fatalf("unexpected key lookup result: %#v", e)
					}
				}
				if posts.Load() != wantPosts || gets.Load() != 2 {
					t.Fatalf("got %d POSTs, %d GETs", posts.Load(), gets.Load())
				}
				return
			}
			if variant == "ok" && e != nil {
				t.Fatal(e)
			}
			if variant != "ok" {
				requireCode(t, e, code)
				want := map[string]any{"reason": reason}
				if variant == "rejected" {
					want = map[string]any{"source": "nras"}
				}
				var sdk *Error
				if !errors.As(e, &sdk) || !maps.Equal(sdk.Details, want) || sdk.Retryable || gets.Load() != 1 || posts.Load() != 1 {
					t.Fatalf("unexpected signed verdict result: %#v, GETs %d, POSTs %d", e, gets.Load(), posts.Load())
				}
			} else {
				err := verifier(t.Context(), `{"nonce":"`+strings.Repeat("22", 32)+`"}`)
				requireCode(t, err, "gpu.jwt_verification_failed")
				if posts.Load() != 2 || gets.Load() != 1 {
					t.Fatalf("got %d POSTs, %d GETs", posts.Load(), gets.Load())
				}
				independent := newNvidiaVerifier(DefaultNVIDIAGPUVerifierOptions{NRASURL: server.URL + nrasURI, JWKSURL: server.URL + jwksURI})
				payload := `{"nonce":"` + n + `"}`
				material, err := independent.fetch(t.Context(), payload)
				if err != nil || gets.Load() != 2 || posts.Load() != 3 {
					t.Fatalf("independent verifier: %v, posts %d, gets %d", err, posts.Load(), gets.Load())
				}
				if material.RequestPayload != payload || material.AttestationJWT != signed || string(material.TrustedJWKS) != string(jwks) {
					t.Fatal("GPU archive did not preserve the request, token and signing keys")
				}
				if err := material.verifyPayload(payload, n); err != nil {
					t.Fatal(err)
				}
			}
		}
		if variant == "expiry" || variant == "rotated" {
			t.Run(variant, func(t *testing.T) { synctest.Test(t, run) })
		} else {
			t.Run(variant, run)
		}
	}
}

type gpuTestTransport func(*http.Request) (*http.Response, error)

func (f gpuTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestGPUServiceURLs(t *testing.T) {
	for _, tc := range []struct {
		name, nrasURL, attestURL string
	}{
		{"defaults", "", "https://nras.attestation.nvidia.com/v3/attest/gpu"},
		{"custom endpoint", "https://attestation.example/attest", "https://attestation.example/attest"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var requests []string
			client := &http.Client{Transport: gpuTestTransport(func(r *http.Request) (*http.Response, error) {
				mu.Lock()
				requests = append(requests, r.Method+" "+r.URL.String())
				mu.Unlock()
				body := `[["JWT","invalid-test-token"]]`
				if r.Method == "GET" {
					body = `{"keys":[]}`
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
			})}
			verifier := CreateDefaultNVIDIAGPUVerifier(DefaultNVIDIAGPUVerifierOptions{
				NRASURL:    tc.nrasURL,
				HTTPClient: client,
			})
			a, q, _ := attestationFixture(t, Ed25519)
			payload := `{"nonce":"` + a.Nonce + `"}`
			a.NvidiaPayload = &payload
			_, err := VerifyModelAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, ModelVerificationOptions{
				CPU: CPUVerifiers{Intel: fixedQuote(q)},
				GPU: GPUVerifiers{NVIDIA: verifier},
			})
			var sdkErr *Error
			if !errors.As(err, &sdkErr) || sdkErr.Code != "gpu.jwt_verification_failed" {
				t.Fatalf("expected the fetched token to fail verification, got %v", err)
			}
			expected := []string{
				"GET https://nras.attestation.nvidia.com/.well-known/jwks.json",
				"POST " + tc.attestURL,
			}
			slices.Sort(requests)
			if !slices.Equal(requests, expected) {
				t.Fatalf("requests = %v, want %v", requests, expected)
			}
		})
	}
}

func TestNvidiaRequestErrors(t *testing.T) {
	raw, err := os.ReadFile("../test-fixtures/nvidia-request-errors.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Method, Code        string
		Status, Gets, Posts int
		NoRetry, Retryable  bool
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%s/%d", tc.Method, tc.Status), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var gets, posts atomic.Int32
				ready := make(chan struct{})
				payload := `{"nonce":"` + strings.Repeat("ab", 32) + `"}`
				client := &http.Client{Transport: gpuTestTransport(func(r *http.Request) (*http.Response, error) {
					reply := `{"keys":[]}`
					if r.Method == http.MethodPost {
						posts.Add(1)
						data, err := io.ReadAll(r.Body)
						if err != nil || string(data) != payload {
							t.Error("NRAS payload changed")
						}
						reply = `[["JWT","unused"]]`
					} else {
						gets.Add(1)
					}
					if r.Method != tc.Method {
						close(ready)
						return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(reply))}, nil
					}
					<-ready
					if tc.Status == 0 {
						return nil, io.ErrUnexpectedEOF
					}
					headers := http.Header{}
					if tc.NoRetry {
						headers.Set("x-should-retry", "false")
					}
					return &http.Response{StatusCode: tc.Status, Header: headers, Body: http.NoBody}, nil
				})}
				verify := CreateDefaultNVIDIAGPUVerifier(DefaultNVIDIAGPUVerifierOptions{HTTPClient: client})
				err := verify(t.Context(), payload)
				details := map[string]any{"reason": "transport"}
				if tc.Status != 0 {
					details = map[string]any{"reason": "http_status", "status": tc.Status}
				}
				var sdk *Error
				if !errors.As(err, &sdk) || sdk.Code != tc.Code || sdk.Retryable != tc.Retryable || !maps.Equal(sdk.Details, details) {
					t.Fatalf("unexpected failure: %#v", err)
				}
				if int(gets.Load()) != tc.Gets || int(posts.Load()) != tc.Posts {
					t.Fatalf("got %d GETs and %d POSTs", gets.Load(), posts.Load())
				}
			})
		})
	}
}

func TestNvidiaPayloadErrors(t *testing.T) {
	raw, err := os.ReadFile("../test-fixtures/nvidia-payload-errors.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ Payload, Code, Reason string }
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	verify := CreateDefaultNVIDIAGPUVerifier(DefaultNVIDIAGPUVerifierOptions{
		HTTPClient: &http.Client{Transport: gpuTestTransport(func(*http.Request) (*http.Response, error) {
			t.Error("invalid NVIDIA evidence reached the network")
			return nil, errors.New("unexpected request")
		})},
	})
	for _, tc := range cases {
		t.Run(tc.Reason, func(t *testing.T) {
			a, q, _ := attestationFixture(t, Ed25519)
			a.NvidiaPayload = &tc.Payload
			binding := ClientBinding{Nonce: a.Nonce}
			_, modelErr := VerifyModelAttestation(t.Context(), a, binding, ModelVerificationOptions{
				CPU: CPUVerifiers{Intel: fixedQuote(q)},
				GPU: GPUVerifiers{NVIDIA: verify},
			})
			_, fetchErr := FetchModelCollateral(t.Context(), a, binding)
			for _, err := range []error{verify(t.Context(), tc.Payload), modelErr, fetchErr} {
				var sdk *Error
				if !errors.As(err, &sdk) || sdk.Code != tc.Code || sdk.Details["reason"] != tc.Reason || sdk.Retryable {
					t.Fatalf("got %#v, want %s/%s", err, tc.Code, tc.Reason)
				}
			}
		})
	}
}

func TestMalformedNvidiaResponsesAreNotRetried(t *testing.T) {
	for _, tc := range []struct {
		token, keys, reason string
	}{
		{`{`, `{"keys":[]}`, "invalid_json"},
		{`[["TOKEN","wrong"]]`, `{"keys":[]}`, "invalid_schema"},
		{`[["JWT","unused"]]`, `{`, "invalid_jwks"},
		{`[["JWT","unused"]]`, `{}`, "invalid_jwks"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			var gets, posts atomic.Int32
			verify := CreateDefaultNVIDIAGPUVerifier(DefaultNVIDIAGPUVerifierOptions{
				HTTPClient: &http.Client{Transport: gpuTestTransport(func(r *http.Request) (*http.Response, error) {
					body := tc.token
					if r.Method == http.MethodGet {
						gets.Add(1)
						body = tc.keys
					} else {
						posts.Add(1)
					}
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
				})},
			})
			err := verify(t.Context(), `{"nonce":"`+strings.Repeat("ab", 32)+`"}`)
			var sdk *Error
			if !errors.As(err, &sdk) || sdk.Code != "gpu.nras_response_invalid" || sdk.Details["reason"] != tc.reason || sdk.Retryable || gets.Load() > 1 || posts.Load() > 1 {
				t.Fatalf("unexpected result: %#v after %d GETs and %d POSTs", err, gets.Load(), posts.Load())
			}
		})
	}
}
