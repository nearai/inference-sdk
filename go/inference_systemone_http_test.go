package nearai

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"os"
	"reflect"
	"testing"
)

func multipartDecision(t *testing.T, imageType string) (string, []byte) {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	if err := form.WriteField("request", `{"model":"canonical/model","state":{"number":9007199254740993},"assets":{"photo":{"part":"picture"}}}`); err != nil {
		t.Fatal(err)
	}
	part, err := form.CreatePart(textproto.MIMEHeader{
		"Content-Disposition": {`form-data; name="picture"; filename="photo"`},
		"Content-Type":        {imageType},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte{0, 1, 2}); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	return form.FormDataContentType(), body.Bytes()
}

func TestSystemOneHTTPClientPreservesProviderWire(t *testing.T) {
	for _, format := range []string{"json", "png", "jpeg"} {
		t.Run(format, func(t *testing.T) {
			media := "application/json; charset=utf-8"
			body := []byte("\xef\xbb\xbf \n" + `{ "model":"canonical/model", "future": 9007199254740993 }` + " \n")
			expected := body
			if format != "json" {
				media, body = multipartDecision(t, "image/"+format)
				expected = []byte(`{"assets":{"photo":{"type":"image","format":"` + format + `","data_base64":"AAEC"}},"model":"canonical/model","state":{"number":9007199254740993}}`)
			}
			client, cloud := systemOneClient(t, true, Ed25519, func(f *systemOneCloud, _ *InferenceOptions) {
				f.expectedRequest = expected
				f.body = `{"id":"different","future_response":true}`
				f.f.encoding = "gzip"
			})
			response, err := client.HTTPClient().Post(client.BaseURL()+"systemone", media, bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			got, err := io.ReadAll(response.Body)
			if err != nil || string(got) != cloud.body || response.Header.Get("Content-Encoding") != "" {
				t.Fatalf("unexpected response %q, %v", got, err)
			}
			id := response.Header.Get("X-Generation-Id")
			receipt, err := client.VerifyResponse(t.Context(), id)
			if err != nil || receipt.ID != cloud.id {
				t.Fatalf("expected receipt from response header, got %q, %v", receipt.ID, err)
			}
		})
	}
}

func TestSystemOneHTTPRejectsMalformedRequestsBeforePreflight(t *testing.T) {
	type testCase struct {
		Name, Media, Encoding, Body string
		Details                     map[string]any
	}
	raw, err := os.ReadFile("../test-fixtures/systemone-requests.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []testCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			client, cloud := systemOneClient(t, false, Ed25519, nil)
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, client.BaseURL()+"systemone", bytes.NewReader([]byte(tc.Body)))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", tc.Media)
			req.Header.Set("Content-Encoding", tc.Encoding)
			_, err = client.HTTPClient().Do(req)
			requireCode(t, err, "api.invalid_input")
			var failure *Error
			if !errors.As(err, &failure) || failure.Retryable || !reflect.DeepEqual(failure.Details, tc.Details) {
				t.Fatalf("invalid diagnostic: %+v", failure)
			}
			if cloud.f.attestations.Load() != 0 || cloud.calls.Load() != 0 {
				t.Fatal("invalid external request triggered preflight or inference")
			}
		})
	}
}

func TestRawSystemOneRejectsConfiguredCompression(t *testing.T) {
	client, cloud := systemOneClient(t, false, Ed25519, func(_ *systemOneCloud, o *InferenceOptions) { o.Headers = http.Header{"Content-Encoding": {"gzip"}} })
	_, err := client.HTTPClient().Post(client.BaseURL()+"systemone", "application/json", bytes.NewReader([]byte(`{"model":"canonical/model"}`)))
	requireCode(t, err, "api.invalid_input")
	if cloud.f.attestations.Load() != 0 || cloud.calls.Load() != 0 {
		t.Fatal("compressed request triggered preflight or inference")
	}
}

func TestSystemOneUsesConfiguredAPIKeyHeader(t *testing.T) {
	cloud := newFakeCloud(t)
	cloud.authorization = ""
	responseBody := systemOneVectors(t).Valid[0]
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/systemone" {
			cloud.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("Api-Key") != "configured" || r.Header.Get("Authorization") != "" || r.Header.Get("Accept") != "application/json" {
			t.Error("System One did not preserve client authentication or require JSON")
		}
		w.Header().Set("X-Generation-Id", "one")
		w.Write(responseBody)
	})
	client, _ := fakeClient(t, handler, func(o *InferenceOptions) {
		o.APIKey = ""
		o.Headers = http.Header{"Api-Key": {"configured"}}
	})
	o := StandaloneInferenceOptions{ClientOptions: client.options.ClientOptions}
	result, err := SystemOneWithHeaders(t.Context(), systemOneRequest(), o, http.Header{
		"Api-Key": {"overridden"}, "Authorization": {"overridden"}, "Accept": {"text/plain"},
	})
	if err != nil || result.DecisionID != "one" {
		t.Fatalf("unexpected decision %q, %v", result.DecisionID, err)
	}
}
