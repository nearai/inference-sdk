package nearai

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"
)

func TestCloudRetryHTTPPolicy(t *testing.T) {
	var cases struct {
		Gateway []struct {
			Status    int
			Headers   map[string]string
			Sends     int
			Retryable bool
		} `json:"gateway_retry"`
	}
	raw, err := os.ReadFile("../test-fixtures/cloud-api-inputs.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases.Gateway {
		t.Run(fmt.Sprint(tc.Status, tc.Headers), func(t *testing.T) {
			calls := 0
			var original string
			opts := ClientOptions{HTTPClient: &http.Client{Transport: cloudTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				nonce := r.URL.Query().Get("nonce")
				if b, err := hex.DecodeString(nonce); err != nil || len(b) != 32 || hex.EncodeToString(b) != nonce {
					t.Fatal("invalid nonce")
				}
				if calls == 1 {
					original = r.URL.String()
				} else if original != r.URL.String() {
					t.Fatal("gateway request changed")
				}
				headers := make(http.Header)
				for k, v := range tc.Headers {
					headers.Set(k, v)
				}
				return &http.Response{StatusCode: tc.Status, Header: headers, Body: http.NoBody}, nil
			})}}
			_, err := FetchGatewayAttestation(WithMaxRetries(t.Context(), 1), opts, GatewayAttestationFetchOptions{})
			requireCode(t, err, "api.http_status")
			e := err.(*Error)
			if calls != tc.Sends || e.Retryable != tc.Retryable || e.Details["status"] != tc.Status || e.Details["resource"] != "gateway_attestation" {
				t.Fatalf("calls %d, error %+v", calls, e)
			}
		})
	}
}

func TestCloudRetrySignatureKeepsCredentialsAndEscapedID(t *testing.T) {
	for _, retries := range []int{0, 2} {
		t.Run(fmt.Sprintf("retries=%d", retries), func(t *testing.T) {
			calls := 0
			opts := ClientOptions{APIKey: "test", HTTPClient: &http.Client{Transport: cloudTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.RequestURI() != "/v1/signature/test%2F1?signing_algo=ed25519" || r.Header.Get("Authorization") != "Bearer test" {
					t.Fatal("signature request changed")
				}
				return &http.Response{StatusCode: 404, Header: http.Header{"Retry-After": {"0"}}, Body: http.NoBody}, nil
			})}}
			ctx := t.Context()
			if retries != 0 {
				ctx = WithMaxRetries(ctx, retries)
			}
			_, err := FetchCompletionSignature(ctx, "test/1", opts, Ed25519)
			requireCode(t, err, "api.http_status")
			e := err.(*Error)
			if calls != 1+retries || !e.Retryable || e.Details["resource"] != "completion_signature" || e.Details["status"] != 404 {
				t.Fatalf("calls %d, error %+v", calls, e)
			}
		})
	}
}

func TestCloudRetryGatewayUsesSuccessfulPeer(t *testing.T) {
	var nonces []string
	opts := ClientOptions{APIKey: "test", Headers: http.Header{"Api-Key": {"test"}, "X-Api-Key": {"test"}, "X-Tenant": {"example"}},
		HTTPClient: &http.Client{Transport: cloudTestTransport(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("X-Tenant") != "example" || r.Header.Get("Authorization") != "" || r.Header.Get("X-Api-Key") != "" || r.Header.Get("Api-Key") != "" {
				t.Fatal("invalid gateway headers")
			}
			nonce := r.URL.Query().Get("nonce")
			nonces = append(nonces, nonce)
			cert := &x509.Certificate{RawSubjectPublicKeyInfo: []byte{byte(len(nonces))}}
			res := &http.Response{StatusCode: 503, Header: http.Header{"Retry-After": {"0"}}, Body: http.NoBody, TLS: &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}}
			if len(nonces) == 2 {
				res.StatusCode = 200
				res.Body = io.NopCloser(strings.NewReader(fmt.Sprintf(`{"gateway_attestation":{"request_nonce":"%s","signing_algo":"ed25519","signing_address":"%s","intel_quote":"aa","event_log":[],"report_data":"%s","info":{"tcb_info":{"app_compose":"{}"}},"tls_cert_fingerprint":"%s"}}`, nonce, strings.Repeat("11", 32), strings.Repeat("22", 64), strings.Repeat("33", 32))))
			}
			return res, nil
		})}}
	got, err := FetchGatewayAttestation(WithMaxRetries(t.Context(), 1), opts, GatewayAttestationFetchOptions{})
	expected := sha256.Sum256([]byte{2})
	if err != nil || len(nonces) != 2 || nonces[0] != nonces[1] || nonces[1] != got.ClientBinding.Nonce || got.ClientBinding.SPKIFingerprint != hex.EncodeToString(expected[:]) {
		t.Fatalf("gateway binding %+v, %v", got.ClientBinding, err)
	}
	if got.Attestation.SPKIFingerprint != strings.Repeat("33", 32) {
		t.Fatal("gateway report fingerprint changed")
	}
}

func TestCloudRetryInterruptedBodyAndTransportError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts []time.Time
		opts := ClientOptions{HTTPClient: &http.Client{Transport: cloudTestTransport(func(*http.Request) (*http.Response, error) {
			attempts = append(attempts, time.Now())
			switch len(attempts) {
			case 1:
				return &http.Response{StatusCode: 503, Header: http.Header{"Retry-After": {"2"}}, Body: http.NoBody}, nil
			case 2, 5:
				return &http.Response{StatusCode: 200, Body: io.NopCloser(iotest.ErrReader(io.ErrUnexpectedEOF))}, nil
			case 3:
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"metadata":{"providerType":"vllm","attestationSupported":true}}`))}, nil
			default:
				return nil, syscall.ECONNRESET
			}
		})}}
		client, err := NewInferenceClient(InferenceOptions{ClientOptions: opts, MaxRetries: 2})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		metadata, err := client.api.modelAttestationCapabilities(t.Context(), "model")
		if err != nil || !SupportsNearModelAttestation(metadata) || len(attempts) != 3 {
			t.Fatalf("metadata: %+v, %v", metadata, err)
		}
		if attempts[1].Sub(attempts[0]) != 2*time.Second || attempts[2].Sub(attempts[1]) < 750*time.Millisecond || attempts[2].Sub(attempts[1]) > time.Second {
			t.Fatal("incorrect retry delay")
		}
		_, err = FetchModelAttestations(WithMaxRetries(t.Context(), 1), "model", opts, ModelAttestationFetchOptions{})
		requireCode(t, err, "api.transport_failed")
		if !errors.Is(err, io.ErrUnexpectedEOF) || err.(*Error).Details["reason"] != "response_body" || len(attempts) != 5 {
			t.Fatalf("wrong last error %v", err)
		}
	})
}

func TestCloudRetryNeverReplaysParsingOrPinFailures(t *testing.T) {
	for _, tc := range []struct{ body, code string }{
		{"{", "api.invalid_json"},
		{`{"model_attestations":[],"extra":NaN}`, "api.invalid_json"},
		{"\xef\xbb\xbf" + `{"model_attestations":false}`, "api.invalid_response"},
		{"{\"extra\":\"\xff\"}", "api.invalid_json"},
		{`{"model_attestations":false}`, "api.invalid_response"},
		{`{"model_attestations":[{"request_nonce":"` + strings.Repeat("00", 32) + `","signing_algo":"ed25519","signing_address":"` + strings.Repeat("ab", 32) + `","intel_quote":"ab","event_log":[],"info":{"tcb_info":{"app_compose":"{}"}}}]}`, "api.nonce_mismatch"},
		{"", "binding.spki_fingerprint_mismatch"},
	} {
		t.Run(tc.code, func(t *testing.T) {
			calls := 0
			opts := ClientOptions{HTTPClient: &http.Client{Transport: cloudTestTransport(func(*http.Request) (*http.Response, error) {
				calls++
				if tc.body == "" {
					return nil, failure(tc.code, syscall.ECONNRESET)
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}}
			_, err := FetchModelAttestations(WithMaxRetries(t.Context(), 2), "example/model", opts, ModelAttestationFetchOptions{})
			requireCode(t, err, tc.code)
			if calls != 1 {
				t.Fatalf("got %d calls, want 1", calls)
			}
		})
	}
}

func TestCloudRetryRequestOverrideDoesNotChangeClientDefault(t *testing.T) {
	calls := 0
	transport := cloudTestTransport(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 503, Header: http.Header{"Retry-After": {"0"}}, Body: http.NoBody}, nil
	})
	client, err := NewInferenceClient(InferenceOptions{ClientOptions: ClientOptions{HTTPClient: &http.Client{Transport: transport}}, MaxRetries: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_, err = client.api.modelAttestationCapabilities(WithMaxRetries(t.Context(), 0), "model")
	requireCode(t, err, "api.http_status")
	if calls != 1 {
		t.Fatalf("zero override sent %d queries", calls)
	}
	_, err = client.api.modelAttestationCapabilities(t.Context(), "model")
	requireCode(t, err, "api.http_status")
	if calls != 4 {
		t.Fatalf("subsequent call sent %d queries", calls-1)
	}
}
