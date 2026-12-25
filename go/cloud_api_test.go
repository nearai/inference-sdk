package nearai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func modelCatalogFixture(t *testing.T) (page, entry []byte) {
	t.Helper()
	body, err := os.ReadFile("../test-fixtures/model-catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalog struct {
		Models []json.RawMessage `json:"models"`
	}
	if err := json.Unmarshal(body, &catalog); err != nil {
		t.Fatal(err)
	}
	return body, catalog.Models[0]
}

func TestListAndRetrieveModels(t *testing.T) {
	catalog, detail := modelCatalogFixture(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer test" {
			t.Error("expected an authenticated GET")
		}
		if r.Header.Get("Api-Key") != "" || r.Header.Get(NoAliasingHeader) != "" {
			t.Error("unexpected API key or forced aliasing policy on a model request")
		}
		switch r.URL.RequestURI() {
		case "/v1/models":
			http.ServeFile(w, r, "../test-fixtures/model-list.json")
		case "/v1/model/list?limit=1&offset=0":
			w.Write(catalog)
		case "/v1/model/example%2Fmodel":
			w.Write(detail)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client, err := NewInferenceClient(InferenceOptions{
		ClientOptions: ClientOptions{
			BaseURL: server.URL + "/v1", APIKey: "test",
			Headers: http.Header{"Api-Key": {"fallback"}},
		},
		E2EE: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	models, err := client.Models.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	model := models.Data[0]
	if model.ID != "example/model" || model.Pricing.Prompt != "0.000001" || model.Architecture.InputModalities[0] != "text" {
		t.Fatal("unexpected model metadata")
	}
	page, err := client.Models.ListCatalog(t.Context(), ModelCatalogParams{Limit: new(1), Offset: new(0)})
	if err != nil {
		t.Fatal(err)
	}
	entry := page.Models[0]
	if page.Total != 2 || entry.ModelID != model.ID || !entry.Metadata.AttestationSupported || entry.InputCostPerToken.Amount != 1000 {
		t.Fatal("unexpected catalog page")
	}
	got, err := client.Models.Retrieve(t.Context(), model.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, &entry) {
		t.Fatal("retrieved model differs from catalog entry")
	}
}

func TestCloseCancelsModelRequests(t *testing.T) {
	started := make(chan struct{}, 3)
	cancelled := make(chan struct{}, 3)
	client, _ := fakeClient(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-r.Context().Done()
		cancelled <- struct{}{}
	}), nil)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 3)
	go func() { _, err := client.Models.List(ctx); done <- err }()
	go func() { _, err := client.Models.ListCatalog(ctx, ModelCatalogParams{}); done <- err }()
	go func() { _, err := client.Models.Retrieve(ctx, "example/model"); done <- err }()

	for range 3 {
		select {
		case <-started:
		case err := <-done:
			t.Fatalf("request finished before Close: %v", err)
		case <-ctx.Done():
			t.Fatal("model requests did not reach the server")
		}
	}
	client.Close()
	for range 3 {
		select {
		case <-cancelled:
		case <-ctx.Done():
			t.Fatal("server did not observe cancellation on Close")
		}
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("expected cancellation, got %v", err)
		}
	}
}

func TestModelEndpointsRejectIncompleteResponses(t *testing.T) {
	list, err := os.ReadFile("../test-fixtures/model-list.json")
	if err != nil {
		t.Fatal(err)
	}
	catalog, detail := modelCatalogFixture(t)
	for _, tc := range []struct{ list, page, entry string }{
		{"example/model", "example/model", "example/model"},
		{"created", "total", "inputCostPerToken"},
		{"supported_features", "amount", "attestationSupported"},
		{"prompt", "metadata", "verifiable"},
	} {
		t.Run(tc.list+"_"+tc.page+"_"+tc.entry, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, field := list, tc.list
				switch r.URL.Path {
				case "/v1/model/list":
					body, field = catalog, tc.page
				case "/v1/model/example/model":
					body, field = detail, tc.entry
				}
				io.WriteString(w, strings.ReplaceAll(string(body), field, ""))
			}))
			defer server.Close()
			client, err := NewInferenceClient(InferenceOptions{ClientOptions: ClientOptions{BaseURL: server.URL + "/v1"}})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			_, err = client.Models.List(t.Context())
			requireCode(t, err, "api.invalid_response")
			_, err = client.Models.ListCatalog(t.Context(), ModelCatalogParams{})
			requireCode(t, err, "api.invalid_response")
			_, err = client.Models.Retrieve(t.Context(), "example/model")
			requireCode(t, err, "api.invalid_response")
		})
	}
}

func TestModelFieldsUseExactNamesAndRejectNullStringElements(t *testing.T) {
	body := `{"id":"example/model","ID":"other","object":"model","created":0,"owned_by":"example",
		"name":null,"supported_sampling_parameters":[],"supported_features":["tools"]}`
	model, err := decodeModelResponse[Model]([]byte(body), validModel)
	if err != nil || model.ID != "example/model" || model.Name != nil {
		t.Fatalf("expected the exact id and no name, got %v, %v", model, err)
	}
	_, err = decodeModelResponse[Model]([]byte(strings.Replace(body, `"tools"`, "null", 1)), validModel)
	requireCode(t, err, "api.invalid_response")

	_, detail := modelCatalogFixture(t)
	withAlias := strings.Replace(string(detail), `"providerType"`, `"aliases":[null],"providerType"`, 1)
	_, err = decodeModelResponse[ModelCatalogEntry]([]byte(withAlias), validCatalogEntry)
	requireCode(t, err, "api.invalid_response")
}

func TestCatalogEntryDistinguishesZeroFromMissing(t *testing.T) {
	_, detail := modelCatalogFixture(t)
	body := strings.ReplaceAll(string(detail), "true", "false")
	entry, err := decodeModelResponse[ModelCatalogEntry]([]byte(body), validCatalogEntry)
	if err != nil || entry.Metadata.AttestationSupported || entry.CostPerImage.Amount != 0 {
		t.Fatalf("expected valid zero price and false flags, got %v, %v", entry, err)
	}
	_, err = decodeModelResponse[ModelCatalogEntry]([]byte(strings.ReplaceAll(body, "false", "null")), validCatalogEntry)
	requireCode(t, err, "api.invalid_response")
}

func TestRetrieveModelRejectsInvalidInputBeforeRequest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("unexpected model request")
	}))
	defer server.Close()
	client, err := NewInferenceClient(InferenceOptions{ClientOptions: ClientOptions{BaseURL: server.URL}})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for _, id := range []string{"", ".", ".."} {
		_, err := client.Models.Retrieve(t.Context(), id)
		requireCode(t, err, "api.invalid_input")
	}
}

func TestSignatureAPIErrorBoundaries(t *testing.T) {
	for _, tt := range []struct{ body, code string }{
		{`{"error_code":"pending","message":"Try later"}`, "api.completion_signature_unavailable"},
		{`{"error_code":"pending","message":"Try later","text":"abc"}`, "api.invalid_response"},
		{`{}`, "api.invalid_response"},
		{
			`{"text":"abc","signature":"ff","signing_algo":"ed25519","signing_address":"` + strings.Repeat("22", 32) + `"}`,
			"api.invalid_response",
		},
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
		c, e := NewAttestationClient(ClientOptions{BaseURL: server.URL})
		if e != nil {
			t.Fatal(e)
		}
		_, e = c.FetchCompletionSignature(context.Background(), "test", Ed25519)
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
		metadata ModelMetadata
		want     bool
	}{
		{ModelMetadata{ProviderType: "external"}, false},
		{ModelMetadata{ProviderType: "tinfoil", AttestationSupported: true}, false},
		{ModelMetadata{ProviderType: "vllm", AttestationSupported: true}, true},
		{ModelMetadata{ProviderType: "vllm"}, false},
	}
	for _, c := range cases {
		if SupportsNearModelAttestation(c.metadata) != c.want {
			t.Fatalf("%+v: got %v, want %v", c.metadata, !c.want, c.want)
		}
	}
}

func TestModelAttestationProvider503StaysRetryableHTTPStatus(t *testing.T) {
	body := []byte(`{"error":{"message":"Provider error: No provider found that supports attestation reports for model: openai/gpt-5","type":"provider_error"}}`)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write(body)
	}))
	defer server.Close()
	client, err := NewAttestationClient(ClientOptions{BaseURL: server.URL + "/v1"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.FetchModelAttestations(context.Background(), "openai/gpt-5", FetchOptions{})
	requireCode(t, err, "api.http_status")
	sdkErr := err.(*Error)
	if sdkErr.Details["status"] != http.StatusServiceUnavailable {
		t.Fatalf("status detail: %v", sdkErr.Details)
	}
	if !sdkErr.Retryable {
		t.Fatal("provider 503 from attestation reports may be transient and must stay retryable")
	}
}

func TestHTTPStatusRetryabilityDependsOnResource(t *testing.T) {
	for _, status := range []int{400, 401, 404, 408, 425, 429, 500} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
			defer server.Close()
			c, err := NewAttestationClient(ClientOptions{BaseURL: server.URL})
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = c.get(context.Background(), "model/test", nil)
			requireCode(t, err, "api.http_status")
			want := status == 408 || status == 425 || status == 429 || status >= 500
			if err.(*Error).Retryable != want {
				t.Fatalf("model status %d: %v", status, err)
			}
			_, err = c.FetchCompletionSignature(context.Background(), "test", Ed25519)
			requireCode(t, err, "api.http_status")
			if err.(*Error).Retryable != (want || status == 404) {
				t.Fatalf("signature status %d: %v", status, err)
			}
		})
	}
}

func TestSignatureNotFoundDoesNotRetryOrChangeCredentials(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/v1/signature/missing" || r.Header.Get("Authorization") != "Bearer test" {
			t.Error("signature lookup changed its path or credentials")
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	client, err := NewAttestationClient(ClientOptions{BaseURL: server.URL + "/v1", APIKey: "test"})
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.FetchCompletionSignature(context.Background(), "missing", Ed25519)

	requireCode(t, err, "api.http_status")
	if !err.(*Error).Retryable || err.(*Error).Details["status"] != http.StatusNotFound {
		t.Fatal("signature 404 must retain the existing retryable HTTP error")
	}
	if requests.Load() != 1 {
		t.Fatalf("signature lookup sent %d requests, want 1", requests.Load())
	}
}

func TestAddressOnlyAttestationFilter(t *testing.T) {
	for _, length := range []int{20, 32} {
		address := strings.Repeat("ab", length)
		q, err := optionsQuery(FetchOptions{SigningAddress: address})
		if err != nil || q.Get("signing_address") != address || q.Get("signing_algo") != "" {
			t.Fatalf("%v %v", q, err)
		}
	}
	if _, err := optionsQuery(FetchOptions{SigningAddress: "ab"}); err == nil {
		t.Fatal("invalid address accepted")
	}
	if _, err := optionsQuery(FetchOptions{SigningAlgo: Ed25519, SigningAddress: strings.Repeat("ab", 20)}); err == nil {
		t.Fatal("algorithm length mismatch accepted")
	}
}

func TestFindModelAttestationsForSignature(t *testing.T) {
	for _, algo := range []SigningAlgo{Ed25519, ECDSA} {
		t.Run(string(algo), func(t *testing.T) {
			length, otherAlgo := 32, ECDSA
			if algo == ECDSA {
				length, otherAlgo = 20, Ed25519
			}
			signer := SigningIdentity{SigningAlgo: algo, SigningAddress: strings.Repeat("ab", length)}
			items := []VerifiedAttestation{
				{Signer: SigningIdentity{SigningAlgo: algo, SigningAddress: strings.Repeat("cd", length)}, InstanceID: "other-key"},
				{Signer: signer, InstanceID: "first", AdvisoryIDs: []string{"original"}, Deployment: MeasuredDeployment{AppCompose: "first-compose"}},
				{Signer: SigningIdentity{SigningAlgo: algo, SigningAddress: "0X" + strings.Repeat("AB", length)}, InstanceID: "second", Deployment: MeasuredDeployment{AppCompose: "second-compose"}},
			}
			items = append(items, items[2])
			sig := CompletionSignature{Kind: "provider_tee", Signer: signer}
			matchingAttestations, err := FindModelAttestationsForSignature(items, sig)
			if err != nil || len(matchingAttestations) != 3 || matchingAttestations[0].InstanceID != "first" || matchingAttestations[1].InstanceID != "second" || matchingAttestations[2].InstanceID != "second" {
				t.Fatalf("shared-signer reports and duplicates: %#v %v", matchingAttestations, err)
			}
			one, err := FindModelAttestationsForSignature(items[1:2], sig)
			if err != nil || len(one) != 1 {
				t.Fatalf("single match: %v", err)
			}
			_, err = FindModelAttestationsForSignature(nil, sig)
			requireCode(t, err, "api.model_attestation_not_found")
			for _, tc := range []struct {
				name string
				sig  CompletionSignature
				code string
			}{
				{"wrong kind", CompletionSignature{Kind: "gateway", Signer: signer}, "api.invalid_input"},
				{"missing signer", CompletionSignature{Kind: "provider_tee", Signer: SigningIdentity{SigningAlgo: algo, SigningAddress: strings.Repeat("ef", length)}}, "api.model_attestation_not_found"},
				{"wrong algorithm", CompletionSignature{Kind: "provider_tee", Signer: SigningIdentity{SigningAlgo: otherAlgo, SigningAddress: signer.SigningAddress}}, "api.model_attestation_not_found"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					_, err := FindModelAttestationsForSignature(items, tc.sig)
					requireCode(t, err, tc.code)
				})
			}
		})
	}
}

func TestReadBoundedMaximumLimit(t *testing.T) {
	body, err := readBounded(strings.NewReader("completion"), math.MaxInt64)
	if err != nil || string(body) != "completion" {
		t.Fatalf("maximum limit discarded body: %q, %v", body, err)
	}
}

func TestUnlistedModelReportUsesConfiguredOrganizationKey(t *testing.T) {
	fixture := newFakeCloud(t)
	fixture.authorization = "Bearer allowed-org-key"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("model") {
			if r.URL.Query().Get("model") != "unlisted-model" {
				t.Errorf("unexpected model: %s", r.URL.Query().Get("model"))
			}
			if r.Header.Get("Authorization") != fixture.authorization {
				http.Error(w, "Unknown model", http.StatusBadRequest)
				return
			}
		}
		fixture.ServeHTTP(w, r)
	}))
	defer server.Close()
	for _, key := range []string{"", "other-org-key", "allowed-org-key"} {
		t.Run(key, func(t *testing.T) {
			client, err := NewAttestationClient(ClientOptions{APIKey: key, BaseURL: server.URL + "/v1"})
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			if _, err = client.FetchGatewayAttestation(ctx, FetchOptions{DisableTLSBinding: true}); err != nil {
				t.Fatal(err)
			}
			report, err := client.FetchModelAttestations(ctx, "unlisted-model", FetchOptions{})
			if key == "allowed-org-key" {
				if err != nil || len(report.Attestations) != 1 {
					t.Fatalf("authorized report: %v, %v", report, err)
				}
			} else if sdk, ok := err.(*Error); !ok || sdk.Code != "api.http_status" || sdk.Details["status"] != 400 {
				t.Fatalf("expected anonymous/unauthorized model rejection, got %v", err)
			}
		})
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
					if customHeaders && r.Header.Get("X-Tenant") != "tenant" {
						t.Error("custom header missing")
					}
					if r.URL.Path == "/v1/attestation/report" {
						fixture.ServeHTTP(w, r)
						return
					}
					want := ""
					if apiKey != "" {
						want = "Bearer test"
					} else if customHeaders {
						want = "Bearer custom"
					}
					if r.Header.Get("Authorization") != want {
						t.Errorf("signature authorization = %q, want %q", r.Header.Get("Authorization"), want)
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
				client, err := NewAttestationClient(options)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = client.FetchGatewayAttestation(ctx, FetchOptions{DisableTLSBinding: true}); err != nil {
					t.Fatal(err)
				}
				if _, err = client.FetchModelAttestations(ctx, "canonical/model", FetchOptions{}); err != nil {
					t.Fatal(err)
				}
				if _, err = client.FetchCompletionSignature(ctx, "test", Ed25519); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestModelAttestationsIgnoreGatewayOHTTPMetadata(t *testing.T) {
	fixture := newFakeCloud(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response := httptest.NewRecorder()
		fixture.ServeHTTP(response, r)
		var envelope map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
			t.Error(err)
			return
		}
		envelope["ohttp_attestation"] = "unused"
		json.NewEncoder(w).Encode(envelope)
	}))
	defer server.Close()
	client, err := NewAttestationClient(ClientOptions{APIKey: "test", BaseURL: server.URL + "/v1"})
	if err != nil {
		t.Fatal(err)
	}
	report, err := client.FetchModelAttestations(context.Background(), "canonical/model", FetchOptions{})
	if err != nil || len(report.Attestations) != 1 {
		t.Fatalf("expected one model report, got %d: %v", len(report.Attestations), err)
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
				opts := FetchOptions{DisableTLSBinding: true}
				var fetch func() error
				client, err := NewAttestationClient(options)
				if err != nil {
					t.Fatal(err)
				}
				fetch = func() error {
					if kind == "gateway" {
						_, err := client.FetchGatewayAttestation(ctx, opts)
						return err
					}
					_, err := client.FetchModelAttestations(ctx, "canonical/model", opts)
					return err
				}

				if err := fetch(); err != nil {
					t.Fatal(err)
				}
				requireCode(t, fetch(), "api.invalid_response")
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
	client, err := NewAttestationClient(ClientOptions{BaseURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.FetchModelMetadata(context.Background(), "model")
	requireCode(t, err, "api.http_status")
	if len(paths) != 1 || paths[0] != "/model/model" {
		t.Fatalf("unexpected requests: %v", paths)
	}
}
