package nearai

import (
	"context"
	"crypto/sha512"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	openai "github.com/openai/openai-go/v3"
)

func TestEmbeddings(t *testing.T) {
	const path = "/v1/embeddings"
	var restored CreateEmbeddingResponse
	for _, encrypted := range []bool{true, false} {
		cloud := newFakeCloud(t)
		cloud.tee = true
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != path {
				cloud.ServeHTTP(w, r)
				return
			}
			if cloud.attestations.Load() == 0 || r.Header.Get("X-Model-Pub-Key") != cloud.a.SigningPublicKey {
				t.Error("missing model preflight or pin")
			}
			wire, _ := io.ReadAll(r.Body)
			input := wire
			response := map[string]any{"object": "list", "model": "canonical/model", "data": []any{map[string]any{"object": "embedding", "index": 0, "embedding": []float64{1, -2}}}, "usage": map[string]int{"prompt_tokens": 2, "total_tokens": 2}}
			if encrypted {
				outer, err := decodeObject(wire)
				if err != nil || len(outer) != 2 || outer["model"] != "canonical/model" || r.Header.Get("X-Encryption-Version") != "4" {
					t.Error("unexpected envelope")
					return
				}
				reply := r.Header.Get("X-Client-Pub-Key")
				aad, _ := buildV4RequestAAD(Ed25519, reply, path, "canonical/model", false)
				secretKey := sha512.Sum512(cloud.priv.Seed())
				frame, secret, err := decryptBytesWithAADAndSharedSecret(outer["encrypted_request"].(string), e2eeKey{algo: Ed25519, secret: secretKey[:32]}, aad)
				if err != nil {
					t.Error(err)
					return
				}
				_, nonce, inner, err := decodeV4RequestFrame(frame)
				if err != nil {
					t.Error(err)
					return
				}
				input = inner
				response["id"] = "emb-test"
				ct, err := encryptV4Blob(response, Ed25519, reply, secret, nonce, [16]byte{1}, path, false, e2eeV4FrameKindResponse, 0, true)
				if err != nil {
					t.Error(err)
					return
				}
				response = map[string]any{"id": "emb-test", "usage": response["usage"], "encrypted_response": ct}
			}
			parsed, _ := decodeObject(input)
			if items, ok := parsed["input"].([]any); !ok || len(items) != 1 || items[0] != "hello" || parsed["dimensions"] != json.Number("2") {
				t.Error("invalid embedding input")
			}
			raw, _ := json.Marshal(response)
			if encrypted {
				cloud.mu.Lock()
				cloud.signatures["emb-test"] = cloud.completionSignature(wire, raw, true)
				cloud.mu.Unlock()
			}
			writeChunkedResponse(w, raw, false, 200)
		})
		c, _ := fakeClient(t, handler, func(o *InferenceOptions) { o.E2EE = encrypted; o.E2EEVersion = 0 })
		params := EmbeddingNewParams{
			Model:          "canonical/model",
			Input:          openai.EmbeddingNewParamsInputUnion{OfArrayOfStrings: []string{"hello"}},
			Dimensions:     openai.Int(2),
			EncodingFormat: openai.EmbeddingNewParamsEncodingFormatFloat,
		}
		result, err := c.Embeddings.New(context.Background(), params)
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Data) != 1 || len(result.Data[0].Embedding) != 2 || result.Data[0].Embedding[0] != 1 || result.Data[0].Embedding[1] != -2 || result.Usage.TotalTokens != 2 {
			t.Fatal("incorrect embedding")
		}
		if err := json.Unmarshal([]byte(result.RawJSON()), &restored); err != nil {
			t.Fatal(err)
		}
		if restored.ID != result.ID || restored.RawJSON() != result.RawJSON() || restored.Data[0].Embedding[1] != -2 {
			t.Fatalf("unexpected restored embedding: %+v", restored)
		}
		if encrypted {
			if result.ID != "emb-test" {
				t.Fatalf("id = %q", result.ID)
			}
			receipt, err := c.VerifyResponse(t.Context(), result.ID)
			if err != nil || receipt.ID != result.ID || receipt.SignatureKind != "provider_tee" || cloud.signatureCalls.Load() != 1 {
				t.Fatalf("unexpected embedding receipt: %+v, %v", receipt, err)
			}
		} else if result.ID != "" || cloud.signatureCalls.Load() != 0 {
			t.Error("unexpected receipt for an embedding without an ID")
		}
	}
}

func TestEmbeddingsRejectInvalidResponses(t *testing.T) {
	for _, tc := range []struct {
		status          int
		mediaType, body string
		encrypted       bool
	}{
		{204, "application/json", "", false},
		{200, "application/json", `{"data":[]}`, false},
		{200, "text/plain", `{"data":[{}]}`, false},
		{200, "text/event-stream", "data: [DONE]\n\n", true},
	} {
		cloud := newFakeCloud(t)
		cloud.tee = true
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/embeddings" {
				cloud.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Content-Type", tc.mediaType)
			w.WriteHeader(tc.status)
			io.WriteString(w, tc.body)
		})
		c, _ := fakeClient(t, handler, func(o *InferenceOptions) {
			o.E2EE, o.E2EEVersion = tc.encrypted, E2EEVersion4
		})
		_, err := c.Embeddings.New(t.Context(), EmbeddingNewParams{
			Model: "canonical/model",
			Input: openai.EmbeddingNewParamsInputUnion{OfString: openai.String("hello")},
		})
		requireCode(t, err, "api.invalid_response")
	}
}

func TestEmbeddingsRejectUnsupportedModes(t *testing.T) {
	for _, tc := range []struct {
		version E2EEVersion
		mode    string
		stream  bool
	}{{3, "", false}, {4, "ephemeral", false}, {4, "", true}} {
		cloud := newFakeCloud(t)
		c, _ := fakeClient(t, cloud, func(o *InferenceOptions) { o.E2EE = true; o.E2EEVersion = tc.version; o.ModelKeyMode = tc.mode })
		raw, _ := json.Marshal(map[string]any{"model": "canonical/model", "input": "hello", "stream": tc.stream})
		req, _ := http.NewRequest("POST", c.BaseURL()+"embeddings", strings.NewReader(string(raw)))
		_, err := c.RoundTrip(req)
		requireCode(t, err, "api.invalid_input")
		if cloud.metadata.Load() != 0 || cloud.attestations.Load() != 0 || cloud.signatureCalls.Load() != 0 {
			t.Fatal("unsupported embeddings request should fail before verification")
		}
	}
}
