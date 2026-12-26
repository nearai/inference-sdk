package nearai

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"testing"
)

func TestBatchReceipt(t *testing.T) {
	var cases []struct {
		Path, Name, Header, Expected string
		Algorithm                    SigningAlgo
		Body                         json.RawMessage
	}
	raw, err := os.ReadFile("../test-fixtures/inference-batches.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.Path+"/"+tc.Name, func(t *testing.T) {
			sent := 0
			transport := cloudTestTransport(func(req *http.Request) (*http.Response, error) {
				sent++
				if req.URL.Path != "/v1/"+tc.Path {
					t.Error(req.URL.Path)
				}
				headers := http.Header{"Content-Type": {"application/json"}}
				if tc.Header != "" {
					headers.Set("Inference-Id", tc.Header)
				}
				return &http.Response{StatusCode: 200, Header: headers, Body: io.NopCloser(bytes.NewReader(tc.Body))}, nil
			})
			receipt := NewResponseReceipt()
			opts := EmbeddingOptions{
				ClientOptions: ClientOptions{HTTPClient: &http.Client{Transport: transport}},
				SigningAlgo:   tc.Algorithm, Receipt: receipt,
			}
			var id string
			var err error
			if tc.Path == "embeddings" {
				var result *CreateEmbeddingResponse
				result, err = NewEmbedding(t.Context(), embeddingParams(), opts)
				if err == nil {
					id = result.ID
				}
			} else {
				var result *ImagesResponse
				result, err = GenerateImage(t.Context(), ImageGenerateParams{Model: "canonical/model", Prompt: "a sailboat"}, opts)
				if err == nil {
					id = result.ID
				}
			}
			recorded, lookupErr := receipt.ID()
			if tc.Expected == "" {
				requireCode(t, err, "api.invalid_response")
				requireCode(t, lookupErr, "api.completion_not_found")
			} else if err != nil || id != tc.Expected || recorded != id {
				t.Fatalf("result %q, receipt %q, error %v", id, recorded, err)
			}
			if sent != 1 {
				t.Fatal(sent)
			}
		})
	}
}

func TestDecodeSavedBatchResults(t *testing.T) {
	var vectors CreateEmbeddingResponse
	if err := json.Unmarshal([]byte(`{"id":"e","data":[{"embedding":[1,2]}]}`), &vectors); err != nil {
		t.Fatal(err)
	}
	if vectors.ID != "e" || len(vectors.Data[0].Embedding) != 2 {
		t.Fatal("lost embedding data or receipt ID")
	}

	var images ImagesResponse
	if err := json.Unmarshal([]byte(`{"id":"i","data":[{"url":"image.png"}]}`), &images); err != nil {
		t.Fatal(err)
	}
	if images.ID != "i" || images.Data[0].URL != "image.png" {
		t.Fatal("lost image data or receipt ID")
	}
}
