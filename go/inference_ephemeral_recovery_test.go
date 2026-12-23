package nearai

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
)

func TestInterruptedKeyRejectionRetriesWithoutRotating(t *testing.T) {
	raw, err := os.ReadFile("../test-fixtures/ephemeral-model-key.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Case struct {
			Status, Sends int
			Body          string
			NextBody      string `json:"next_body"`
			MaxRetries    int    `json:"max_retries"`
		} `json:"interrupted_rejection"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	tc := fixture.Case
	cloud := newFakeCloud(t)
	cloud.tee, cloud.extraModel = true, true
	var pins []string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			cloud.ServeHTTP(w, r)
			return
		}
		pins = append(pins, r.Header.Get("X-Model-Pub-Key"))
		body := tc.NextBody
		if len(pins) == 1 {
			body = tc.Body
			w.Header().Set("Content-Length", strconv.Itoa(len(body)+1))
			w.Header().Set("Retry-After", "0")
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(tc.Status)
		io.WriteString(w, body)
	})
	client, _ := fakeClient(t, handler, func(o *InferenceOptions) {
		o.E2EE = true
		o.E2EEVersion = E2EEVersion4
		o.ModelKeyMode = "ephemeral"
		o.MaxRetries = tc.MaxRetries
	})
	stream := client.Chat.Completions.NewStreaming(t.Context(), typedChatRequest())
	requireInferenceHTTPStatus(t, streamStartError(t, stream), tc.Status)
	if len(pins) != tc.Sends || pins[0] != pins[1] || cloud.modelReports.Load() != 1 {
		t.Fatal("interrupted rejection must retry once with the same key and evidence")
	}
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
						handler = testOHTTPHandler(t, cloud, handler, false)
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
