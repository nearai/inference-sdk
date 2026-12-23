package nearai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

type cloudTestTransport func(*http.Request) (*http.Response, error)

func (f cloudTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func modelFixtures(t *testing.T) (list, page, entry []byte) {
	t.Helper()
	read := func(name string) []byte {
		raw, err := os.ReadFile("../test-fixtures/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	list, page = read("model-list"), read("model-catalog")
	var data struct{ Models []json.RawMessage }
	if err := json.Unmarshal(page, &data); err != nil || len(data.Models) != 1 {
		t.Fatalf("invalid catalog fixture: %v", err)
	}
	return list, page, data.Models[0]
}

func TestModelsStandaloneAndClientSkipPreflight(t *testing.T) {
	list, page, entry := modelFixtures(t)
	paths := []string{"/v1/models", "/v1/model/list?limit=1&offset=0", "/v1/model/example%2Fmodel"}
	bodies := [][]byte{list, page, entry}
	calls := 0
	transport := cloudTestTransport(func(r *http.Request) (*http.Response, error) {
		index := calls % 3
		calls++
		if r.Method != "GET" || r.URL.RequestURI() != paths[index] {
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.RequestURI())
		}
		if r.Header.Get("Authorization") != "Bearer test" || r.Header.Get("Api-Key") != "" || r.Header.Get("X-Tenant") != "example" {
			t.Fatal("incorrect catalog headers")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(bodies[index]))}, nil
	})
	opts := ClientOptions{BaseURL: "https://gateway.test/v1///", APIKey: "test", Headers: http.Header{"Api-Key": {"fallback"}, "x-tenant": {"example"}}, HTTPClient: &http.Client{Transport: transport}}
	client, err := NewInferenceClient(InferenceOptions{ClientOptions: opts, E2EE: true})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	query := ModelCatalogQuery{Limit: new(1), Offset: new(0)}
	ctx := t.Context()
	models, err := ListModels(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := ListModelCatalog(ctx, opts, query)
	if err != nil {
		t.Fatal(err)
	}
	item, err := RetrieveModel(ctx, "example/model", opts)
	if err != nil {
		t.Fatal(err)
	}
	if !SupportsNearModelAttestation(item.Metadata) {
		t.Fatal("expected model evidence")
	}
	for i, value := range []any{models, catalog, item} {
		var got, want any
		encoded, err := json.Marshal(value)
		if err != nil || json.Unmarshal(encoded, &got) != nil || json.Unmarshal(bodies[i], &want) != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("model data lost: %s", encoded)
		}
	}
	if got, err := client.Models.List(ctx); err != nil || !reflect.DeepEqual(got, models) {
		t.Fatalf("list: %+v, %v", got, err)
	}
	if got, err := client.Models.ListCatalog(ctx, query); err != nil || !reflect.DeepEqual(got, catalog) {
		t.Fatalf("catalog: %+v, %v", got, err)
	}
	if got, err := client.Models.Retrieve(ctx, "example/model"); err != nil || !reflect.DeepEqual(got, item) {
		t.Fatalf("entry: %+v, %v", got, err)
	}
	client.Close()
	_, err = client.Models.List(ctx)
	requireCode(t, err, "api.client_closed")
	_, err = client.Models.ListCatalog(ctx, query)
	requireCode(t, err, "api.client_closed")
	_, err = client.Models.Retrieve(ctx, "example/model")
	requireCode(t, err, "api.client_closed")
	if _, err = ListModels(ctx, opts); err != nil || calls != 7 {
		t.Fatalf("standalone list after client close: %v, got %d requests, want 7", err, calls)
	}
}

func TestModelsCancelInFlight(t *testing.T) {
	started := make(chan struct{})
	transport := cloudTestTransport(func(r *http.Request) (*http.Response, error) {
		started <- struct{}{}
		select {
		case <-r.Context().Done():
			return nil, r.Context().Err()
		case <-time.After(time.Second):
			t.Error("catalog request was not canceled")
			return nil, context.DeadlineExceeded
		}
	})
	opts := ClientOptions{HTTPClient: &http.Client{Transport: transport}}
	client, err := NewInferenceClient(InferenceOptions{ClientOptions: opts})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	done := make(chan error)
	ctx, cancel := context.WithCancel(t.Context())
	go func() { _, err := client.Models.List(ctx); done <- err }()
	<-started
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("caller cancellation: %v", err)
	}
	go func() { _, err := client.Models.Retrieve(t.Context(), "example/model"); done <- err }()
	<-started
	client.Close()
	requireCode(t, <-done, "api.client_closed")
}

func TestModelQueriesRejectInvalidOptionsBeforeDispatch(t *testing.T) {
	opts := ClientOptions{HTTPClient: &http.Client{Transport: cloudTestTransport(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid input caused a request")
		return nil, nil
	})}}
	for _, headers := range []http.Header{{"bad key": {"test"}}, {"x-tenant": {"bad\nvalue"}}} {
		opts.Headers = headers
		_, err := ListModels(t.Context(), opts)
		requireCode(t, err, "api.invalid_input")
	}
	opts.Headers = nil
	_, err := ListModels(WithMaxRetries(t.Context(), -1), opts)
	requireCode(t, err, "api.invalid_input")
}

func TestModelsValidateFullCatalogOnlyOnPublicReads(t *testing.T) {
	list, page, entry := modelFixtures(t)
	badPrice := func(b []byte) []byte { return bytes.Replace(b, []byte(`, "currency": "USD"`), nil, 1) }
	check := func(err error, path string) {
		t.Helper()
		requireCode(t, err, "api.invalid_response")
		if err.(*Error).Details["path"] != path {
			t.Fatalf("error details: %v, want path %q", err.(*Error).Details, path)
		}
	}
	_, err := decodeModelCatalog(badPrice(page))
	check(err, "models[0].inputCostPerToken.currency")
	_, err = decodeCatalogEntry(badPrice(entry), "")
	check(err, "inputCostPerToken.currency")
	var models struct{ Data []json.RawMessage }
	if err := json.Unmarshal(list, &models); err != nil {
		t.Fatal(err)
	}
	item := models.Data[0]
	emptyID := func(raw []byte) []byte { return bytes.Replace(raw, []byte("example/model"), nil, 1) }
	_, err = decodeModelList(bytes.Replace(list, item, bytes.Join([][]byte{item, emptyID(item)}, []byte(",")), 1))
	check(err, "data[1].id")
	_, err = decodeCatalogEntry(emptyID(entry), "")
	check(err, "modelId")
	_, err = decodeModelList(bytes.Replace(list, []byte(`["tools"]`), []byte(`["tools",null]`), 1))
	check(err, "data[0].supported_features[1]")
	_, err = decodeModelList(bytes.Replace(list, []byte(`["text"]`), []byte(`[null]`), 1))
	check(err, "data[0].architecture.inputModalities[0]")
	badAliases := func(raw []byte) []byte {
		return bytes.Replace(raw, []byte(`"metadata": {`), []byte(`"metadata": {"aliases":[null],`), 1)
	}
	_, err = decodeModelCatalog(badAliases(page))
	check(err, "models[0].metadata.aliases[0]")

	api, err := newCloudAPI(ClientOptions{HTTPClient: &http.Client{Transport: cloudTestTransport(func(*http.Request) (*http.Response, error) {
		raw := bytes.Replace(badPrice(entry), []byte(`"attestationSupported": true`), []byte(`"attestationSupported": true, "AttestationSupported": false`), 1)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := api.modelAttestationCapabilities(t.Context(), "example/model")
	if err != nil || !SupportsNearModelAttestation(got) || got.ModelID != "example/model" {
		t.Fatalf("attestation capabilities: %+v, %v", got, err)
	}
}

func TestListModelsKeepsCallerAPIKeyHeader(t *testing.T) {
	list, _, _ := modelFixtures(t)
	transport := cloudTestTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.Header.Get("Api-Key") != "custom" || r.Header.Get("Authorization") != "" {
			t.Fatal("unexpected method or authentication headers")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(list))}, nil
	})
	models, err := ListModels(t.Context(), ClientOptions{Headers: http.Header{"Api-Key": {"custom"}}, HTTPClient: &http.Client{Transport: transport}})
	if err != nil || len(models.Data) != 1 || models.Data[0].ID != "example/model" {
		t.Fatalf("list: %+v, %v", models, err)
	}
}

func TestModelCatalogOptionalFieldsAndProviderConfig(t *testing.T) {
	_, _, entry := modelFixtures(t)
	raw := strings.Replace(string(entry), `"metadata": {`, `"extra":true,"cacheReadCostPerToken":null,"metadata":{"modelIcon":null,"providerConfig":{"region":null},`, 1)
	item, err := decodeCatalogEntry([]byte(raw), "")
	if err != nil {
		t.Fatal(err)
	}
	value, present := item.Metadata.ProviderConfig["region"]
	if !present || value != nil || item.CacheReadCostPerToken != nil || item.Metadata.ModelIcon != nil {
		t.Fatalf("unexpected data: %+v", item)
	}
}

func TestModelRetrievalDoesNotReplaceAuthenticatedPreflight(t *testing.T) {
	_, _, entry := modelFixtures(t)
	cloud := newFakeCloud(t)
	cloud.tee = true
	client, _ := fakeClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/model/") && cloud.attestations.Load() == 0 {
			data := strings.Replace(string(entry), "example/model", "canonical/model", 1)
			io.WriteString(w, strings.Replace(data, `"attestationSupported": true`, `"attestationSupported": false`, 1))
			return
		}
		cloud.ServeHTTP(w, r)
	}), nil)
	entryResult, err := client.Models.Retrieve(t.Context(), "canonical/model")
	if err != nil || entryResult.Metadata.AttestationSupported || cloud.attestations.Load() != 0 {
		t.Fatalf("public entry %+v: %v", entryResult, err)
	}
	result, err := client.VerifyDeployment(t.Context(), "canonical/model")
	if err != nil || len(result.Models) != 1 || cloud.metadata.Load() != 1 {
		t.Fatalf("preflight used stale metadata: %v", err)
	}
}
