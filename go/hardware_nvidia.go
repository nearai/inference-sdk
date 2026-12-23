package nearai

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/sync/errgroup"
)

type NvidiaCollateral struct {
	// RequestPayload is the exact request body sent to NRAS for this JWT.
	RequestPayload string
	AttestationJWT string
	// TrustedJWKS is the JSON body obtained independently from a trusted NVIDIA key source.
	TrustedJWKS json.RawMessage
}

func (m *NvidiaCollateral) verifyPayload(payload, nonce string) error {
	if m == nil || m.RequestPayload != payload {
		return invalidCollateral("collateral.gpu", errors.New("missing or mismatched GPU collateral"))
	}
	return verifyNrasJWT(m.AttestationJWT, m.TrustedJWKS, nonce)
}

type nvidiaJWKS struct {
	raw  json.RawMessage
	Keys []struct{ Kty, Crv, X, Y, Kid, Alg, Use string }
}

func (s nvidiaJWKS) hasKey(kid string) bool {
	for _, key := range s.Keys {
		if key.Kid == kid {
			return true
		}
	}
	return false
}

type nvidiaVerifier struct {
	options DefaultNVIDIAGPUVerifierOptions
	keys    verifiedCache[string, *nvidiaJWKS]
}

// DefaultNVIDIAGPUVerifierOptions configures the NVIDIA attestation and signing-key requests.
type DefaultNVIDIAGPUVerifierOptions struct {
	// NRASURL is a complete GPU attestation POST URL.
	// It defaults to https://nras.attestation.nvidia.com/v3/attest/gpu.
	NRASURL string
	// JWKSURL defaults to NVIDIA's official signing-key endpoint.
	JWKSURL    string
	HTTPClient *http.Client
}

// CreateDefaultNVIDIAGPUVerifier authenticates NVIDIA's ES384 overall verdict, issuer,
// validity interval and nonce. A custom JWKS URL must be a trusted key source.
// Omit the options to use NVIDIA's NRAS and JWKS endpoints.
func CreateDefaultNVIDIAGPUVerifier(options ...DefaultNVIDIAGPUVerifierOptions) NVIDIAGPUVerifier {
	o, err := verifierOption(options, "nvidia")
	if err != nil {
		return func(context.Context, string) error { return err }
	}
	verifier := newNvidiaVerifier(o)
	return func(ctx context.Context, payload string) error {
		_, err := verifier.fetch(ctx, payload)
		return err
	}
}

func newNvidiaVerifier(o DefaultNVIDIAGPUVerifierOptions) *nvidiaVerifier {
	if o.NRASURL == "" {
		o.NRASURL = "https://nras.attestation.nvidia.com/v3/attest/gpu"
	}
	if o.JWKSURL == "" {
		o.JWKSURL = "https://nras.attestation.nvidia.com/.well-known/jwks.json"
	}
	var client http.Client
	if o.HTTPClient != nil {
		client = *o.HTTPClient
	}
	client.CheckRedirect = noMaterialRedirect
	client.Jar = nil
	o.HTTPClient = &client
	return &nvidiaVerifier{options: o}
}

func (v *nvidiaVerifier) request(ctx context.Context, method, target string, body []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, materialTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	code := "gpu.nras_request_failed"
	if method == http.MethodGet {
		code = "gpu.jwks_request_failed"
	}
	res, raw, err := fetchVerificationMaterial(v.options.HTTPClient, req, 8<<20)
	if err != nil {
		return nil, &Error{Code: code, Retryable: true, Cause: err, Details: map[string]any{"reason": "transport"}}
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, &Error{Code: code, Retryable: (retryPolicy{verification: true}).retryable(res),
			Details: map[string]any{"reason": "http_status", "status": res.StatusCode},
		}
	}
	return raw, nil
}

func (v *nvidiaVerifier) fetchToken(ctx context.Context, payload string) (string, error) {
	raw, e := v.request(ctx, http.MethodPost, v.options.NRASURL, []byte(payload))
	if e != nil {
		return "", e
	}
	var result []json.RawMessage
	if err := json.Unmarshal(raw, &result); err != nil || len(result) < 1 {
		if !json.Valid(raw) {
			return "", detail("gpu.nras_response_invalid", "reason", "invalid_json")
		}
		return "", detail("gpu.nras_response_invalid", "reason", "invalid_schema")
	}
	var entry []json.RawMessage
	if json.Unmarshal(result[0], &entry) != nil || len(entry) < 2 {
		return "", detail("gpu.nras_response_invalid", "reason", "invalid_schema")
	}
	var label, token string
	if json.Unmarshal(entry[0], &label) != nil || label != "JWT" || json.Unmarshal(entry[1], &token) != nil || token == "" {
		return "", detail("gpu.nras_response_invalid", "reason", "invalid_schema")
	}
	return token, nil
}

func (v *nvidiaVerifier) loadKeys(ctx context.Context) (download[string, *nvidiaJWKS], error) {
	return v.keys.get(ctx, v.options.JWKSURL, func() (*nvidiaJWKS, error) {
		var set nvidiaJWKS
		raw, err := v.request(ctx, http.MethodGet, v.options.JWKSURL, nil)
		if err != nil {
			return nil, err
		}
		if json.Unmarshal(raw, &set) != nil || set.Keys == nil {
			return nil, detail("gpu.nras_response_invalid", "reason", "invalid_jwks")
		}
		set.raw = raw
		return &set, nil
	})
}

func nvidiaPayloadNonce(payload string) (string, error) {
	var request map[string]json.RawMessage
	if err := json.Unmarshal([]byte(payload), &request); err != nil {
		var syntax *json.SyntaxError
		if errors.As(err, &syntax) {
			return "", detail("gpu.payload_invalid", "reason", "invalid_json")
		}
		return "", detail("gpu.payload_invalid", "reason", "nonce_missing")
	}
	var nonce *string
	if json.Unmarshal(request["nonce"], &nonce) != nil || nonce == nil {
		return "", detail("gpu.payload_invalid", "reason", "nonce_missing")
	}
	if _, err := verificationInputHex(*nonce, "nvidiaPayload.nonce", 32); err != nil {
		return "", err
	}
	return *nonce, nil
}

func verifyGPUChallenge(payload, nonce string) error {
	reported, err := nvidiaPayloadNonce(payload)
	if err != nil {
		return err
	}
	if !sameHex(reported, nonce) {
		return detail("binding.nonce_mismatch", "source", "nvidiaPayload")
	}
	return nil
}

func (v *nvidiaVerifier) fetch(ctx context.Context, payload string) (*NvidiaCollateral, error) {
	o := v.options
	if err := validateVerifierURL(o.NRASURL, "NRASURL", true); err != nil {
		return nil, err
	}
	if err := validateVerifierURL(o.JWKSURL, "JWKSURL", true); err != nil {
		return nil, err
	}
	nonce, err := nvidiaPayloadNonce(payload)
	if err != nil {
		return nil, err
	}

	jwks, cached := v.keys.peek(o.JWKSURL)
	var token string
	group, fetchCtx := errgroup.WithContext(ctx)
	group.Go(func() error {
		var err error
		token, err = v.fetchToken(fetchCtx, payload)
		return err
	})
	if !cached {
		group.Go(func() error {
			var err error
			jwks, err = v.loadKeys(fetchCtx)
			return err
		})
	}
	if err := group.Wait(); err != nil {
		return nil, err
	}
	err = verifyNrasVerdict(token, nonce, func(kid string) (*nvidiaJWKS, error) {
		if !time.Now().Before(jwks.expires) || !jwks.value.hasKey(kid) {
			v.keys.evict(jwks)
			var err error
			jwks, err = v.loadKeys(ctx)
			if err != nil {
				return nil, err
			}
		}
		return jwks.value, nil
	})
	if err != nil {
		return nil, err
	}
	v.keys.remember(jwks)
	return &NvidiaCollateral{RequestPayload: payload, AttestationJWT: token, TrustedJWKS: jwks.value.raw}, nil
}

func verifyNrasJWT(token string, raw []byte, nonce string) error {
	var jwks nvidiaJWKS
	if json.Unmarshal(raw, &jwks) != nil || jwks.Keys == nil {
		return detail("gpu.nras_response_invalid", "reason", "invalid_jwks")
	}
	return verifyNrasVerdict(token, nonce, func(string) (*nvidiaJWKS, error) { return &jwks, nil })
}

func verifyNrasVerdict(token, nonce string, resolve func(string) (*nvidiaJWKS, error)) error {
	var lookupErr error
	claims := jwt.MapClaims{}
	parsed, e := jwt.ParseWithClaims(token, claims, func(t *jwt.Token) (any, error) {
		kid, ok := t.Header["kid"].(string)
		if !ok || kid == "" {
			return nil, detail("gpu.jwt_verification_failed", "reason", "key_not_found")
		}
		var jwks *nvidiaJWKS
		jwks, lookupErr = resolve(kid)
		if lookupErr != nil {
			return nil, lookupErr
		}
		var selected *ecdsa.PublicKey
		for _, key := range jwks.Keys {
			if key.Kid != kid || key.Kty != "EC" || key.Crv != "P-384" || (key.Alg != "" && key.Alg != "ES384") || (key.Use != "" && key.Use != "sig") {
				continue
			}
			x, e := base64.RawURLEncoding.DecodeString(key.X)
			if e != nil {
				return nil, e
			}
			y, e := base64.RawURLEncoding.DecodeString(key.Y)
			if e != nil {
				return nil, e
			}
			p := &ecdsa.PublicKey{Curve: elliptic.P384(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
			if len(x) != 48 || len(y) != 48 || !p.Curve.IsOnCurve(p.X, p.Y) || selected != nil {
				return nil, detail("gpu.jwt_verification_failed", "reason", "invalid_signature")
			}
			selected = p
		}
		if selected == nil {
			return nil, detail("gpu.jwt_verification_failed", "reason", "key_not_found")
		}
		return selected, nil
	}, jwt.WithValidMethods([]string{"ES384"}), jwt.WithIssuer("https://nras.attestation.nvidia.com"), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
	if lookupErr != nil {
		return lookupErr
	}
	if e != nil || !parsed.Valid {
		var sdk *Error
		if errors.As(e, &sdk) {
			return sdk
		}
		reason := "invalid_claims"
		switch {
		case parsed != nil && parsed.Method != nil && parsed.Method.Alg() != "ES384":
			reason = "unsupported_algorithm"
		case errors.Is(e, jwt.ErrTokenSignatureInvalid), errors.Is(e, jwt.ErrTokenUnverifiable):
			reason = "invalid_signature"
		case errors.Is(e, jwt.ErrTokenExpired):
			reason = "expired"
		case errors.Is(e, jwt.ErrTokenNotValidYet), errors.Is(e, jwt.ErrTokenUsedBeforeIssued):
			reason = "not_yet_valid"
		}
		return &Error{Code: "gpu.jwt_verification_failed", Details: map[string]any{"reason": reason}, Cause: e}
	}
	for _, field := range []string{"iat", "nbf", "exp"} {
		if number, ok := claims[field].(float64); !ok || math.Trunc(number) != number {
			return detail("gpu.jwt_verification_failed", "reason", "invalid_claims")
		}
	}
	n, _ := claims["eat_nonce"].(string)
	verdict, ok := claims["x-nvidia-overall-att-result"].(bool)
	if _, err := hex.DecodeString(n); !ok || len(n) != 64 || err != nil {
		return detail("gpu.jwt_verification_failed", "reason", "invalid_claims")
	}
	if !sameHex(n, nonce) {
		return detail("gpu.jwt_verification_failed", "reason", "nonce_mismatch")
	}
	if !verdict {
		return detail("gpu.attestation_rejected", "source", "nras")
	}
	return nil
}
