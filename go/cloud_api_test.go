package nearai

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
)

type cloudTestTransport func(*http.Request) (*http.Response, error)

func (f cloudTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func testCloudAPI(t *testing.T, opts ClientOptions) *cloudAPI {
	t.Helper()
	api, err := newCloudAPI(opts)
	if err != nil {
		t.Fatal(err)
	}
	return api
}

func TestSignatureAPIErrorBoundaries(t *testing.T) {
	for _, tt := range []struct{ body, code string }{
		{`{"error_code":"pending","message":"Try later"}`, "api.completion_signature_unavailable"},
		{`{"error_code":"pending","message":"Try later","text":"abc"}`, "api.invalid_response"},
		{`{"error_code":"pending","message":"Try later","signing_algo":null}`, "api.invalid_response"},
		{`{"error_code":"pending"}`, "api.invalid_response"},
		{`{}`, "api.invalid_response"},
		{
			`{"text":"abc","signature":"ff","signing_algo":"ed25519","signing_address":"ff","signature_kind":"gateway"}`,
			"api.invalid_response",
		},
		{
			`{"text":"abc","signature":"ff","signing_algo":"ed25519","signing_address":"ff","signature_kind":"unknown"}`,
			"api.invalid_response",
		},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, tt.body) }))
		_, e := FetchCompletionSignature(t.Context(), "test", ClientOptions{BaseURL: server.URL}, Ed25519)
		server.Close()
		requireCode(t, e, tt.code)
		if tt.code == "api.completion_signature_unavailable" {
			sdk := e.(*Error)
			if sdk.Details["providerErrorCode"] != "pending" || sdk.Details["providerMessage"] != "Try later" {
				t.Fatal(sdk.Details)
			}
		}
	}
}

func TestSupportsNearModelAttestation(t *testing.T) {
	cases := []struct {
		metadata ModelAttestationCapabilities
		want     bool
	}{
		{ModelAttestationCapabilities{ProviderType: "external"}, false},
		{ModelAttestationCapabilities{ProviderType: "tinfoil", AttestationSupported: true}, false},
		{ModelAttestationCapabilities{ProviderType: "vllm", AttestationSupported: true}, true},
		{ModelAttestationCapabilities{ProviderType: "vllm"}, false},
	}
	for _, c := range cases {
		if SupportsNearModelAttestation(c.metadata) != c.want {
			t.Fatalf("%+v: got %v, want %v", c.metadata, !c.want, c.want)
		}
	}
}

func TestModelAttestationCapabilitiesUseExactFlags(t *testing.T) {
	transport := cloudTestTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.RequestURI() != "/v1/model/example%2Fmodel" {
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL)
		}
		const body = `{"metadata":{"providerType":"vllm","attestationSupported":true,"AttestationSupported":false}}`
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	api := testCloudAPI(t, ClientOptions{HTTPClient: &http.Client{Transport: transport}})
	got, err := api.modelAttestationCapabilities(t.Context(), "example/model")
	if err != nil || !SupportsNearModelAttestation(got) || got.ModelID != "example/model" {
		t.Fatalf("attestation capabilities: %+v, %v", got, err)
	}
}

func TestModelAttestationHTTPStatus(t *testing.T) {
	for _, tc := range []struct {
		status    int
		message   string
		retryable bool
	}{
		{400, "Unknown model", false},
		{503, "Provider error: No provider found that supports attestation reports for model: openai/gpt-5", true},
	} {
		t.Run(strconv.Itoa(tc.status), func(t *testing.T) {
			transport := cloudTestTransport(func(*http.Request) (*http.Response, error) {
				body := fmt.Sprintf(`{"error":{"message":%q,"type":"provider_error"}}`, tc.message)
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			opts := ClientOptions{HTTPClient: &http.Client{Transport: transport}}
			_, err := FetchModelAttestations(t.Context(), "openai/gpt-5", opts, ModelAttestationFetchOptions{})
			requireCode(t, err, "api.http_status")
			e := err.(*Error)
			if e.Details["status"] != tc.status || e.Details["resource"] != "model_attestation" || e.Retryable != tc.retryable {
				t.Fatalf("unexpected model attestation error: %+v", e)
			}
		})
	}
}

func TestHTTPStatusRetryabilityDependsOnResource(t *testing.T) {
	for _, status := range []int{400, 401, 404, 408, 409, 425, 429, 500} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
			defer server.Close()
			opts := ClientOptions{BaseURL: server.URL}
			_, err := testCloudAPI(t, opts).modelAttestationCapabilities(t.Context(), "test")
			requireCode(t, err, "api.http_status")
			want := status == 408 || status == 409 || status == 425 || status == 429 || status >= 500
			if err.(*Error).Retryable != want {
				t.Fatalf("model status %d: %v", status, err)
			}
			_, err = FetchCompletionSignature(t.Context(), "test", opts, Ed25519)
			requireCode(t, err, "api.http_status")
			if err.(*Error).Retryable != (want || status == 404) {
				t.Fatalf("signature status %d: %v", status, err)
			}
		})
	}
}

func TestCloudAPIInputs(t *testing.T) {
	var cases struct {
		BaseURLs []string                           `json:"invalid_base_urls"`
		PathIDs  []string                           `json:"invalid_path_ids"`
		Signers  []struct{ Address, Reason string } `json:"invalid_signers"`
	}
	raw, err := os.ReadFile("../test-fixtures/cloud-api-inputs.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	check := func(err error, field, reason string) {
		t.Helper()
		requireCode(t, err, "api.invalid_input")
		e := err.(*Error)
		if e.Retryable || e.Details["field"] != field || e.Details["reason"] != reason {
			t.Fatalf("expected %s %s, got %v", field, reason, e.Details)
		}
	}
	for _, base := range cases.BaseURLs {
		_, err := newCloudAPI(ClientOptions{BaseURL: base})
		check(err, "BaseURL", "invalid_url")
		if err.(*Error).Details["expected"] != "an absolute HTTP(S) URL without a query or fragment" {
			t.Fatal(err.(*Error).Details)
		}
		_, err = NewInferenceClient(InferenceOptions{ClientOptions: ClientOptions{BaseURL: base}})
		check(err, "BaseURL", "invalid_url")
	}
	opts := ClientOptions{HTTPClient: &http.Client{Transport: cloudTestTransport(func(*http.Request) (*http.Response, error) {
		t.Error("unexpected request")
		return nil, fmt.Errorf("invalid input")
	})}}
	client, err := NewInferenceClient(InferenceOptions{ClientOptions: opts})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for _, id := range cases.PathIDs {
		_, err := FetchCompletionSignature(t.Context(), id, opts, Ed25519)
		check(err, "completionID", "unsupported_value")
		reason := "unsupported_value"
		if id == "" {
			reason = "missing_model"
		}
		_, err = client.api.modelAttestationCapabilities(t.Context(), id)
		check(err, "model", reason)
		_, err = client.VerifyDeployment(t.Context(), id)
		check(err, "model", reason)
	}
	_, err = FetchModelAttestations(t.Context(), "", opts, ModelAttestationFetchOptions{})
	check(err, "model", "missing_model")
	signer := SigningIdentity{SigningAlgo: ECDSA, SigningAddress: strings.Repeat("22", 20)}
	for _, tc := range cases.Signers {
		bad := SigningIdentity{SigningAlgo: ECDSA, SigningAddress: tc.Address}
		_, err := FetchModelAttestations(t.Context(), "canonical/model", opts, ModelAttestationFetchOptions{SigningAddress: tc.Address})
		check(err, "SigningAddress", tc.Reason)
		_, err = FindModelAttestationsForSignature(nil, CompletionSignature{Kind: "provider_tee", Signer: bad})
		check(err, "signature.Signer.SigningAddress", tc.Reason)
		_, err = FindModelAttestationsForSignature([]VerifiedAttestation{{Signer: signer}, {Signer: bad}}, CompletionSignature{Kind: "provider_tee", Signer: signer})
		check(err, "attestations[1].Signer.SigningAddress", tc.Reason)
	}
}

func TestAddressOnlyAttestationFilter(t *testing.T) {
	for _, length := range []int{20, 32} {
		address := strings.Repeat("ab", length)
		q, err := signingQuery("", address)
		if err != nil || q.Get("signing_address") != address || q.Get("signing_algo") != "" {
			t.Fatalf("%v %v", q, err)
		}
	}
	if _, err := signingQuery(Ed25519, strings.Repeat("ab", 20)); err == nil {
		t.Fatal("algorithm length mismatch accepted")
	}
}

func TestReadBoundedMaximumLimit(t *testing.T) {
	body, err := readBounded(strings.NewReader("completion"), math.MaxInt64)
	if err != nil || string(body) != "completion" {
		t.Fatalf("maximum limit discarded body: %q, %v", body, err)
	}
}

func TestOptionalAPIKeyAndAttestationHeaders(t *testing.T) {
	for _, apiKey := range []string{"", "test"} {
		for _, customHeaders := range []bool{false, true} {
			t.Run(fmt.Sprintf("key=%s/headers=%t", apiKey, customHeaders), func(t *testing.T) {
				fixture := newFakeCloud(t)
				fixture.authorization = ""
				if apiKey != "" {
					fixture.authorization = "Bearer test"
				} else if customHeaders {
					fixture.authorization = "Bearer custom"
				}
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					gateway := r.URL.Path == "/v1/attestation/report" && !r.URL.Query().Has("model")
					var wantAPIKey, wantXAPIKey string
					if customHeaders && !gateway {
						wantXAPIKey = "x-api-key"
						if apiKey == "" {
							wantAPIKey = "api-key"
						}
					}
					if r.Header.Get("Api-Key") != wantAPIKey || r.Header.Get("X-Api-Key") != wantXAPIKey {
						t.Errorf("incorrect API key headers for %s", r.URL.Path)
					}
					if customHeaders && r.Header.Get("X-Tenant") != "tenant" {
						t.Error("custom header missing")
					}
					if r.URL.Path == "/v1/attestation/report" {
						if !gateway && r.URL.Query().Get("model") != "unlisted-model" {
							t.Error("unexpected model")
						}
						fixture.ServeHTTP(w, r)
						return
					}
					if r.Header.Get("Authorization") != fixture.authorization {
						t.Error("incorrect signature authorization")
					}
					json.NewEncoder(w).Encode(map[string]string{
						"text": "request:response", "signature": "aa", "signature_kind": "provider_tee",
						"signing_algo": "ed25519", "signing_address": strings.Repeat("22", 32),
					})
				}))
				defer server.Close()
				options := ClientOptions{BaseURL: server.URL + "/v1", APIKey: apiKey}
				if customHeaders {
					options.Headers = http.Header{"Authorization": {"Bearer custom"}, "Api-Key": {"api-key"}, "X-Api-Key": {"x-api-key"}, "X-Tenant": {"tenant"}}
				}
				ctx := context.Background()
				if _, err := FetchGatewayAttestation(ctx, options, GatewayAttestationFetchOptions{DisableTLSBinding: true}); err != nil {
					t.Fatal(err)
				}
				if _, err := FetchModelAttestations(ctx, "unlisted-model", options, ModelAttestationFetchOptions{}); err != nil {
					t.Fatal(err)
				}
				if _, err := FetchCompletionSignature(ctx, "test", options, Ed25519); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestAttestationAPIBindsEveryReport(t *testing.T) {
	for _, kind := range []string{"gateway", "model"} {
		for _, invalid := range []string{"nonce", "TLS layout", "secondary report"} {
			if kind == "gateway" && invalid == "secondary report" {
				continue
			}
			t.Run(kind+"/"+invalid, func(t *testing.T) {
				fixture := newFakeCloud(t)
				var nonces []string
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					nonces = append(nonces, r.URL.Query().Get("nonce"))
					recorder := httptest.NewRecorder()
					fixture.ServeHTTP(recorder, r)
					var envelope map[string]any
					if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
						t.Error(err)
						return
					}
					if len(nonces) == 1 {
						json.NewEncoder(w).Encode(envelope)
						return
					}
					var report map[string]any
					field := "model_attestations"

					if kind == "gateway" {
						report = envelope["gateway_attestation"].(map[string]any)
					} else {
						report = envelope[field].([]any)[0].(map[string]any)
					}
					switch invalid {
					case "nonce":
						report["request_nonce"] = nonces[0]
					case "TLS layout":
						report["tls_cert_fingerprint"] = strings.Repeat("11", 32)
					case "secondary report":
						second := make(map[string]any)
						for key, value := range report {
							second[key] = value
						}
						second["request_nonce"] = nonces[0]
						envelope[field] = []any{report, second}
					}
					json.NewEncoder(w).Encode(envelope)
				}))
				defer server.Close()
				ctx := context.Background()
				options := ClientOptions{APIKey: "test", BaseURL: server.URL + "/v1"}
				fetch := func() error {
					if kind == "gateway" {
						_, err := FetchGatewayAttestation(ctx, options, GatewayAttestationFetchOptions{DisableTLSBinding: true})
						return err
					}
					_, err := FetchModelAttestations(ctx, "canonical/model", options, ModelAttestationFetchOptions{})
					return err
				}
				if err := fetch(); err != nil {
					t.Fatal(err)
				}
				want := "api.nonce_mismatch"
				if invalid == "TLS layout" {
					want = "api.invalid_response"
				}
				requireCode(t, fetch(), want)
				if len(nonces) != 2 || len(nonces[0]) != 64 || nonces[0] == nonces[1] {
					t.Fatalf("requests did not get independent client nonces: %v", nonces)
				}
			})
		}
	}
}

func TestEvidenceRequestsDoNotFollowRedirects(t *testing.T) {
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		http.Redirect(w, r, "/redirected", http.StatusFound)
	}))
	defer server.Close()
	_, err := testCloudAPI(t, ClientOptions{BaseURL: server.URL}).modelAttestationCapabilities(t.Context(), "model")
	requireCode(t, err, "api.http_status")
	if len(paths) != 1 || paths[0] != "/model/model" {
		t.Fatalf("unexpected requests: %v", paths)
	}
}

func TestFetchGatewayRejectsMalformedOHTTPProof(t *testing.T) {
	for _, field := range []string{"signing_algo", "signing_key", "key_config", "signature"} {
		t.Run(field, func(t *testing.T) {
			f := newFakeCloud(t)
			f.ohttp = &OHTTPAttestation{SigningAlgo: Ed25519, SigningKey: strings.Repeat("11", 32), KeyConfig: "aa", Signature: strings.Repeat("22", 64)}
			switch field {
			case "signing_algo":
				f.ohttp.SigningAlgo = ECDSA
			case "signing_key":
				f.ohttp.SigningKey = "aa"
			case "key_config":
				f.ohttp.KeyConfig = "invalid"
			case "signature":
				f.ohttp.Signature = "aa"
			}
			_, err := FetchGatewayAttestation(WithMaxRetries(t.Context(), 2), ClientOptions{HTTPClient: &http.Client{Transport: f}}, GatewayAttestationFetchOptions{DisableTLSBinding: true})
			requireCode(t, err, "api.invalid_response")
			if f.attestations.Load() != 1 || err.(*Error).Details["path"] != "ohttp_attestation."+field {
				t.Fatalf("unexpected proof error: %v", err)
			}
		})
	}
}
