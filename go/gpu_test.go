package nearai

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	jwt "github.com/golang-jwt/jwt/v5"
)

func TestGPUVerifiesSignedVerdictAndNonce(t *testing.T) {
	key, e := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	n := strings.Repeat("11", 32)
	for _, variant := range []string{"ok", "rotated", "still missing", "wrong nonce", "rejected", "expired", "wrong issuer", "missing nbf", "wrong signature", "unknown kid", "verdict timeout", "jwks timeout"} {
		t.Run(variant, func(t *testing.T) {
			claims := jwt.MapClaims{
				"iss":                         "https://nras.attestation.nvidia.com",
				"iat":                         time.Now().Unix() - 1,
				"nbf":                         time.Now().Unix() - 1,
				"exp":                         time.Now().Unix() + 60,
				"eat_nonce":                   n,
				"x-nvidia-overall-att-result": true,
			}
			switch variant {
			case "wrong nonce":
				claims["eat_nonce"] = strings.Repeat("22", 32)
			case "rejected":
				claims["x-nvidia-overall-att-result"] = false
			case "expired":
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
			token.Header["kid"] = "rotated"
			next, err := token.SignedString(key)
			if err != nil {
				t.Fatal(err)
			}
			var posts, gets atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				expectedPath := "/keys"
				if r.Method == "POST" {
					posts.Add(1)
					expectedPath = "/proxy/nras/v3/attest/gpu"
				} else {
					gets.Add(1)
				}
				if r.URL.Path != expectedPath {
					t.Errorf("request path = %s, want %s", r.URL.Path, expectedPath)
				}
				if (variant == "verdict timeout" && r.Method == "POST") || (variant == "jwks timeout" && r.Method == "GET") {
					w.Header().Set("Retry-After", "0")
					w.WriteHeader(http.StatusRequestTimeout)
					return
				}
				if r.Method == "POST" {
					verdict := signed
					if posts.Load() > 1 && (variant == "rotated" || variant == "still missing") {
						verdict = next
					}
					json.NewEncoder(w).Encode([]any{[]any{"JWT", verdict}, map[string]any{}})
				} else {
					kid := "test"
					if gets.Load() > 1 && variant == "rotated" {
						kid = "rotated"
					}
					json.NewEncoder(w).Encode(map[string]any{
						"keys": []any{
							map[string]any{
								"kty": "EC",
								"crv": "P-384",
								"kid": kid,
								"alg": "ES384",
								"x":   base64.RawURLEncoding.EncodeToString(key.X.FillBytes(make([]byte, 48))),
								"y":   base64.RawURLEncoding.EncodeToString(key.Y.FillBytes(make([]byte, 48))),
							},
						},
					})
				}
			}))
			defer server.Close()
			verifier := CreateGPUEvidenceVerifier(GPUVerifierOptions{
				NRASURL: server.URL + "/proxy/nras/v3/attest/gpu",
				JWKSURL: server.URL + "/keys",
			})
			e = verifier(context.Background(), `{"nonce":"`+n+`"}`)
			code := "gpu.jwt_verification_failed"
			if variant == "rejected" {
				code = "gpu.attestation_rejected"
			}
			if strings.HasSuffix(variant, "timeout") {
				code = "gpu.nras_request_failed"
				var sdkErr *Error
				if !errors.As(e, &sdkErr) || !sdkErr.Retryable {
					t.Fatalf("timeout is not retryable: %v", e)
				}
			}
			if variant == "rotated" || variant == "still missing" {
				if e != nil {
					t.Fatal(e)
				}
				err := verifier(t.Context(), `{"nonce":"`+n+`"}`)
				if variant == "still missing" {
					requireCode(t, err, code)
				} else if err != nil {
					t.Fatal(err)
				}
				if posts.Load() != 2 || gets.Load() != 2 {
					t.Fatalf("got %d POSTs, %d GETs", posts.Load(), gets.Load())
				}
				return
			}
			if variant == "ok" && e != nil {
				t.Fatal(e)
			}
			if variant != "ok" {
				requireCode(t, e, code)
			} else {
				err := verifier(t.Context(), `{"nonce":"`+strings.Repeat("22", 32)+`"}`)
				requireCode(t, err, "gpu.jwt_verification_failed")
				if posts.Load() != 2 || gets.Load() != 1 {
					t.Fatalf("got %d POSTs, %d GETs", posts.Load(), gets.Load())
				}
			}
		})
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
			var requests []string
			client := &http.Client{Transport: gpuTestTransport(func(r *http.Request) (*http.Response, error) {
				requests = append(requests, r.Method+" "+r.URL.String())
				body := `[["JWT","invalid-test-token"]]`
				if r.Method == "GET" {
					body = `{"keys":[]}`
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
			})}
			verifier := CreateGPUEvidenceVerifier(GPUVerifierOptions{
				NRASURL:    tc.nrasURL,
				HTTPClient: client,
			})
			err := verifier(context.Background(), `{"nonce":"`+strings.Repeat("11", 32)+`"}`)
			var sdkErr *Error
			if !errors.As(err, &sdkErr) || sdkErr.Code != "gpu.jwt_verification_failed" {
				t.Fatalf("expected the fetched token to fail verification, got %v", err)
			}
			expected := []string{
				"POST " + tc.attestURL,
				"GET https://nras.attestation.nvidia.com/.well-known/jwks.json",
			}
			if !slices.Equal(requests, expected) {
				t.Fatalf("requests = %v, want %v", requests, expected)
			}
		})
	}
}

func TestJWKSRetryDoesNotResubmitEvidence(t *testing.T) {
	var calls []string
	client := &http.Client{Transport: gpuTestTransport(func(r *http.Request) (*http.Response, error) {
		calls = append(calls, r.Method)
		body := `[["JWT","invalid-test-token"]]`
		if r.Method == http.MethodGet {
			if len(calls) == 2 {
				return nil, io.EOF
			}
			body = `{"keys":[]}`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	verify := CreateGPUEvidenceVerifier(GPUVerifierOptions{HTTPClient: client})
	err := verify(t.Context(), `{"nonce":"`+strings.Repeat("11", 32)+`"}`)
	requireCode(t, err, "gpu.jwt_verification_failed")
	if !slices.Equal(calls, []string{"POST", "GET", "GET"}) {
		t.Fatalf("requests = %v", calls)
	}
}

func TestSharedJWKSOutlivesFirstCaller(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var gets atomic.Int32
		client := &http.Client{Transport: gpuTestTransport(func(r *http.Request) (*http.Response, error) {
			body := `[["JWT","invalid-test-token"]]`
			if r.Method == http.MethodGet {
				gets.Add(1)
				select {
				case <-r.Context().Done():
					return nil, r.Context().Err()
				case <-release:
				}
				body = `{"keys":[]}`
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		verify := CreateGPUEvidenceVerifier(GPUVerifierOptions{HTTPClient: client})
		payload := `{"nonce":"` + strings.Repeat("11", 32) + `"}`
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first, second := make(chan error, 1), make(chan error, 1)
		go func() { first <- verify(ctx, payload) }()
		synctest.Wait()
		go func() { second <- verify(t.Context(), payload) }()
		synctest.Wait()
		cancel()
		if err := <-first; !errors.Is(err, context.Canceled) {
			t.Fatalf("first caller: %v", err)
		}
		synctest.Wait()
		close(release)
		// The remaining caller gets the keys and reaches token verification.
		requireCode(t, <-second, "gpu.jwt_verification_failed")
		if gets.Load() != 1 {
			t.Fatalf("JWKS requests = %d", gets.Load())
		}
	})
}

func TestGPUResponseBodyTimeout(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodGet} {
		var calls atomic.Int32
		client := &http.Client{Transport: gpuTestTransport(func(r *http.Request) (*http.Response, error) {
			var body io.Reader = strings.NewReader(`[["JWT","invalid-test-token"]]`)
			if r.Method == method {
				calls.Add(1)
				body = iotest.ErrReader(context.DeadlineExceeded)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(body)}, nil
		})}
		verify := CreateGPUEvidenceVerifier(GPUVerifierOptions{HTTPClient: client})
		err := verify(t.Context(), `{"nonce":"`+strings.Repeat("11", 32)+`"}`)
		var sdk *Error
		if !errors.As(err, &sdk) || !sdk.Retryable || !errors.Is(err, context.DeadlineExceeded) || calls.Load() != 1 {
			t.Fatalf("%s: %d attempts, error = %v", method, calls.Load(), err)
		}
	}
}

func TestGPURetryBudget(t *testing.T) {
	payload := `{"nonce":"` + strings.Repeat("11", 32) + `"}`
	for _, tc := range []struct {
		status   int
		after    string
		attempts int
	}{
		{408, "0", 3}, {429, "0", 3}, {503, "0", 3}, {409, "0", 1}, {429, "30", 1},
	} {
		calls := 0
		client := &http.Client{Transport: gpuTestTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			body, err := io.ReadAll(r.Body)
			r.Body.Close()
			if err != nil || r.Method != "POST" || string(body) != payload {
				t.Fatal("NRAS payload changed")
			}
			return &http.Response{StatusCode: tc.status, Header: http.Header{"Retry-After": {tc.after}}, Body: http.NoBody}, nil
		})}
		verify := CreateGPUEvidenceVerifier(GPUVerifierOptions{HTTPClient: client})
		err := verify(context.Background(), payload)
		var sdk *Error
		if !errors.As(err, &sdk) || sdk.Details["status"] != tc.status || calls != tc.attempts {
			t.Fatalf("%+v: got %d requests and %v", tc, calls, err)
		}
	}
}
