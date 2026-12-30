package nearai

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/option"
)

func embeddingParams() openai.EmbeddingNewParams {
	return openai.EmbeddingNewParams{
		Model:          "canonical/model",
		Input:          openai.EmbeddingNewParamsInputUnion{OfString: openai.String("hello")},
		EncodingFormat: openai.EmbeddingNewParamsEncodingFormatFloat,
	}
}

func batchClient(t *testing.T, cloud *fakeCloud, endpoint inferenceEndpoint, respond http.HandlerFunc, configure func(*InferenceOptions)) *InferenceClient {
	t.Helper()
	client, _ := fakeClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/"+endpoint.path {
			cloud.ServeHTTP(w, r)
			return
		}
		cloud.chats.Add(1)
		if cloud.attestations.Load() == 0 || r.Header.Get("Authorization") != "Bearer test" || r.Header.Get(NoAliasingHeader) != "true" {
			t.Error("missing preflight or incorrect headers")
		}
		if cloud.tee && r.Header.Get("X-Model-Pub-Key") != cloud.a.SigningPublicKey {
			t.Error("missing verified model key")
		}
		respond(w, r)
	}), configure)
	return client
}

func writeSignedBatch(cloud *fakeCloud, w http.ResponseWriter, request, response []byte) {
	cloud.mu.Lock()
	cloud.signatures["batch-1"] = cloud.completionSignature(request, response, cloud.tee)
	cloud.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	writeEncodedResponse(cloud.t, w, response, "gzip")
}

func standaloneEmbeddingOptions(t *testing.T, client *InferenceClient) (EmbeddingOptions, VerifyResponseOptions) {
	t.Helper()
	o, verify := standaloneTestOptions(t, client)
	return EmbeddingOptions{
		ClientOptions: o.ClientOptions, ModelKey: o.ModelKey, Receipt: o.Receipt, E2EE: client.options.E2EE,
	}, verify
}

func TestEmbeddingProviderAndStandaloneRetry(t *testing.T) {
	for _, mode := range []string{"client", "standalone", "external"} {
		t.Run(mode, func(t *testing.T) {
			cloud := newFakeCloud(t)
			cloud.tee = mode != "standalone"
			client := batchClient(t, cloud, embeddingsEndpoint, func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				fields, parseErr := decodeObject(body)
				if err != nil || parseErr != nil || fields["input"] != "hello" || fields["encoding_format"] != "float" || r.Header.Get("X-Test") != "pass" {
					t.Error("unexpected provider request")
				}
				if cloud.chats.Load() == 1 {
					w.Header().Set("Retry-After-Ms", "1")
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				writeSignedBatch(cloud, w, body, []byte(" \n"+`{"id":"batch-1","object":"list","data":[{"object":"embedding","index":0,"embedding":[1,-2]}]}`+" \n"))
			}, func(o *InferenceOptions) {
				if mode == "external" {
					o.MaxRetries = 1
				}
			})
			opts := []option.RequestOption{option.WithHeader("X-Test", "pass"), option.WithMaxRetries(1)}
			var result *CreateEmbeddingResponse
			var err error
			var o EmbeddingOptions
			var verify VerifyResponseOptions
			switch mode {
			case "client":
				result, err = client.Embeddings.New(t.Context(), embeddingParams(), opts...)
			case "standalone":
				o, verify = standaloneEmbeddingOptions(t, client)
				result, err = NewEmbedding(t.Context(), embeddingParams(), o, opts...)
			case "external":
				api := openai.NewClient(
					option.WithAPIKey("provider-key"),
					option.WithBaseURL(client.BaseURL()),
					option.WithHTTPClient(client.HTTPClient()),
					option.WithMaxRetries(0),
				)
				external, e := api.Embeddings.New(t.Context(), embeddingParams(), option.WithHeader("X-Test", "pass"))
				if e != nil {
					t.Fatal(e)
				}
				result = &CreateEmbeddingResponse{CreateEmbeddingResponse: external}
				if err := json.Unmarshal([]byte(external.JSON.ExtraFields["id"].Raw()), &result.ID); err != nil {
					t.Fatal(err)
				}
			}
			if err != nil || len(result.Data) != 1 || !slices.Equal(result.Data[0].Embedding, []float64{1, -2}) {
				t.Fatalf("invalid embedding result %v, %v", result, err)
			}
			id := result.ID
			if id != "batch-1" {
				t.Fatalf("missing provider ID %q, %v", id, err)
			}
			if mode != "standalone" {
				receipt, err := client.VerifyResponse(t.Context(), id)
				if err != nil || receipt.SignatureKind != "provider_tee" {
					t.Fatalf("unexpected model receipt %q, %v", receipt.SignatureKind, err)
				}
			} else {
				checkStandaloneReceipt(t, o.Receipt, verify, id)
			}
			if cloud.chats.Load() != 2 || cloud.signatureCalls.Load() != 1 {
				t.Fatal("expected one retry and one signature lookup")
			}
		})
	}
}

func TestTruncatedOHTTPEmbeddingDoesNotRetainReceipt(t *testing.T) {
	cloud := newFakeCloud(t)
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/embeddings" {
			cloud.ServeHTTP(w, r)
			return
		}
		cloud.chats.Add(1)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"batch-1","data":[{"embedding":[1,-2]}]}`)
	})
	client, _ := fakeClient(t, testOHTTPHandler(t, cloud, inner, true), func(o *InferenceOptions) {
		o.OHTTP = true
	})
	_, err := client.Embeddings.New(t.Context(), embeddingParams())
	requireCode(t, err, "ohttp.decryption_failed")
	_, err = client.VerifyResponse(t.Context(), "batch-1")
	requireCode(t, err, "api.completion_not_found")
	if cloud.signatureCalls.Load() != 0 || cloud.chats.Load() != 1 {
		t.Fatal("truncated embedding triggered verification or replay")
	}
}

func TestEmbeddingBase64ReturnsVectorsAndID(t *testing.T) {
	cloud := newFakeCloud(t)
	client := batchClient(t, cloud, embeddingsEndpoint, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Generation-Id", "unrelated")
		body, _ := io.ReadAll(r.Body)
		writeSignedBatch(cloud, w, body, []byte(`{"id":"batch-1","data":[{"embedding":"AACAPwAAAMA="}]}`))
	}, nil)
	o, verify := standaloneEmbeddingOptions(t, client)
	params := embeddingParams()
	params.EncodingFormat = openai.EmbeddingNewParamsEncodingFormatBase64
	result, err := NewEmbedding(t.Context(), params, o)
	if err != nil || len(result.Data) != 1 || !slices.Equal(result.Data[0].Embedding, []float64{1, -2}) {
		t.Fatalf("expected OpenAI's decoded vector, got %v, %v", result, err)
	}
	if !strings.Contains(result.RawJSON(), "AACAPwAAAMA=") {
		t.Error("base64 data missing from provider JSON")
	}
	if result.ID != "batch-1" {
		t.Fatal(result.ID)
	}
	checkStandaloneReceipt(t, o.Receipt, verify, result.ID)
}

func TestEmbeddingInvalidModesFailBeforePreflight(t *testing.T) {
	for _, mode := range []string{"stream", "encrypted-stream", "v3", "ephemeral"} {
		t.Run(mode, func(t *testing.T) {
			cloud := newFakeCloud(t)
			client, _ := fakeClient(t, cloud, func(o *InferenceOptions) {
				o.E2EE, o.E2EEVersion = mode != "stream", E2EEVersion4
				if mode == "v3" {
					o.E2EEVersion = E2EEVersion3
				}
				if mode == "ephemeral" {
					o.ModelKeyMode = "ephemeral"
				}
			})
			_, err := client.Embeddings.New(t.Context(), embeddingParams(), option.WithJSONSet("stream", strings.HasSuffix(mode, "stream")))
			requireCode(t, err, "api.invalid_input")
			if cloud.attestations.Load() != 0 {
				t.Fatal("invalid request triggered preflight")
			}
		})
	}
}

func TestMalformedEmbeddingLeavesIDAvailable(t *testing.T) {
	cloud := newFakeCloud(t)
	client := batchClient(t, cloud, embeddingsEndpoint, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if cloud.chats.Load() == 1 {
			io.WriteString(w, `{"id":"batch-1","data":[{"embedding":[1,2]},null]}`)
			return
		}
		io.WriteString(w, `{"id":"batch-1","data":[{"embedding":[1,2]}]}`)
	}, nil)
	_, err := client.Embeddings.New(t.Context(), embeddingParams())
	requireCode(t, err, "api.invalid_response")
	result, err := client.Embeddings.New(t.Context(), embeddingParams())
	if err != nil || result.ID != "batch-1" || cloud.chats.Load() != 2 {
		t.Fatalf("corrected response: %v, %v, requests=%d", result, err, cloud.chats.Load())
	}
}

func TestEmbeddingRequiresNonemptyJSONList(t *testing.T) {
	for _, tc := range []struct{ media, body string }{
		{"application/json", ""},
		{"application/json", `{"data":[],"id":"batch-1"}`},
		{"application/json", `{"data":[{"embedding":[0]}]}`},
		{"application/json", `{"data":[{"embedding":[0]}],"id":"  "}`},
		{"application/json", `{"data":[{"embedding":[0]}],"id":""}`},
		{"application/json", `{"data":[{"embedding":[0]}],"id":null}`},
		{"application/json", `{"data":[{"embedding":[0]}],"id":1}`},
		{"application/json", `{"data":[NaN]}`},
		{"text/plain", `{"data":[{}]}`},
		{"text/event-stream", "data: [DONE]\n\n"},
	} {
		t.Run(tc.media+"/"+tc.body, func(t *testing.T) {
			cloud := newFakeCloud(t)
			client := batchClient(t, cloud, embeddingsEndpoint, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.media)
				io.WriteString(w, tc.body)
			}, nil)
			_, err := client.Embeddings.New(t.Context(), embeddingParams())
			requireCode(t, err, "api.invalid_response")
			if cloud.chats.Load() != 1 || cloud.signatureCalls.Load() != 0 {
				t.Fatal("invalid embeddings response was retried or verified")
			}
		})
	}
}

func encryptedBatchClient(t *testing.T, endpoint inferenceEndpoint) *InferenceClient {
	t.Helper()
	cloud := newFakeCloud(t)
	cloud.tee = true
	modelKey := keyFromHexSecret(t, Ed25519, hex.EncodeToString(cloud.priv.Seed()), cloud.a.SigningPublicKey)
	return batchClient(t, cloud, endpoint, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		envelope, parseErr := decodeObject(body)
		ciphertext, _ := envelope["encrypted_request"].(string)
		if err != nil || parseErr != nil || len(envelope) != 2 || envelope["model"] != "canonical/model" || ciphertext == "" ||
			r.Header.Get("X-Encryption-Version") != "4" || r.Header.Get("X-Key-Mode") != "" {
			t.Error("expected an encrypted v4 request")
			return
		}
		replyKey := r.Header.Get("X-Client-Pub-Key")
		aad, err := buildV4RequestAAD(Ed25519, replyKey, r.URL.Path, "canonical/model", false)
		if err != nil {
			t.Error(err)
			return
		}
		frame, secret, err := decryptBytesWithAADAndSharedSecret(ciphertext, modelKey, aad)
		if err != nil {
			t.Error(err)
			return
		}
		_, nonce, request, err := decodeV4RequestFrame(frame)
		var inner struct {
			Input  [][]int64
			Prompt string
		}
		if err != nil || json.Unmarshal(request, &inner) != nil {
			t.Error("invalid batch request")
			return
		}
		var item map[string]any
		if endpoint == imagesEndpoint {
			if inner.Prompt != "a sailboat" {
				t.Error("prompt was not preserved")
			}
			item = map[string]any{"b64_json": "YQ=="}
		} else {
			if len(inner.Input) != 1 || !slices.Equal(inner.Input[0], []int64{11, 12}) {
				t.Error("token array was not preserved")
			}
			item = map[string]any{"embedding": "AACAPwAAAMA="}
		}
		response := map[string]any{"id": "batch-1", "data": []any{item}}
		encrypted, err := encryptV4Blob(response, Ed25519, replyKey, secret, nonce, [16]byte{}, r.URL.Path, false, e2eeV4FrameKindResponse, 0, true)
		if err != nil {
			t.Error(err)
			return
		}
		wire, _ := json.Marshal(map[string]string{"encrypted_response": encrypted})
		writeSignedBatch(cloud, w, body, wire)
	}, func(o *InferenceOptions) { o.E2EE, o.E2EEVersion = true, E2EEVersion4 })
}

func TestImageGenerationV4VerifiesEncryptedWireBytes(t *testing.T) {
	client := encryptedBatchClient(t, imagesEndpoint)
	result, err := client.Images.Generate(t.Context(), ImageGenerateParams{Model: "canonical/model", Prompt: "a sailboat"})
	if err != nil || len(result.Data) != 1 || result.Data[0].B64JSON != "YQ==" {
		t.Fatalf("unexpected image %v, %v", result, err)
	}
	verified, err := client.VerifyResponse(t.Context(), result.ID)
	if err != nil || verified.SignatureKind != "provider_tee" {
		t.Fatalf("encrypted image receipt: %v", err)
	}
}

func TestEmbeddingV4VerifiesEncryptedWireBytes(t *testing.T) {
	client := encryptedBatchClient(t, embeddingsEndpoint)
	params := EmbeddingNewParams{
		Model: "canonical/model",
		Input: openai.EmbeddingNewParamsInputUnion{OfArrayOfTokenArrays: [][]int64{{11, 12}}},
	}
	result, err := client.Embeddings.New(t.Context(), params)
	if err != nil || len(result.Data) != 1 || !slices.Equal(result.Data[0].Embedding, []float64{1, -2}) {
		t.Fatalf("unexpected decrypted vector %v, %v", result, err)
	}
	verified, err := client.VerifyResponse(t.Context(), result.ID)
	if err != nil || verified.SignatureKind != "provider_tee" {
		t.Fatalf("encrypted wire receipt: %q, %v", verified.SignatureKind, err)
	}

	o, verify := standaloneEmbeddingOptions(t, client)
	result, err = NewEmbedding(t.Context(), params, o)
	if err != nil || len(result.Data) != 1 || !slices.Equal(result.Data[0].Embedding, []float64{1, -2}) {
		t.Fatalf("unexpected standalone vector %v, %v", result, err)
	}
	checkStandaloneReceipt(t, o.Receipt, verify, result.ID)
}

func TestEmbeddingHTTPClientPreservesRequestBytes(t *testing.T) {
	cloud := newFakeCloud(t)
	cloud.tee = true
	body := "\xef\xbb\xbf" + `{ "model": "canonical/model", "input": "hello" }`
	client := batchClient(t, cloud, embeddingsEndpoint, func(w http.ResponseWriter, r *http.Request) {
		got, err := io.ReadAll(r.Body)
		if err != nil || string(got) != body || r.Header.Get("X-Key-Mode") != "" || r.Header.Get("X-Encryption-Version") != "" {
			t.Error("input bytes changed or stale encryption headers were forwarded")
		}
		writeSignedBatch(cloud, w, got, []byte(`{"id":"batch-1","data":[{"embedding":[1]}]}`))
	}, nil)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, client.BaseURL()+"embeddings", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Key-Mode", "ephemeral")
	req.Header.Set("X-Encryption-Version", "4")
	req.Header.Set("X-Model-Pub-Key", "unverified")
	res, err := client.HTTPClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if _, err := client.VerifyResponse(t.Context(), "batch-1"); err != nil {
		t.Fatal(err)
	}
}
