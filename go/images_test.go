package nearai

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/option"
)

func imageParams() openai.ImageGenerateParams {
	return openai.ImageGenerateParams{
		Model:  "canonical/model",
		Prompt: "A small sailboat on a calm lake",
		Size:   openai.ImageGenerateParamsSize1024x1024,
	}
}

func imageClient(t *testing.T, cloud *fakeCloud, respond http.HandlerFunc, configure func(*InferenceOptions)) *InferenceClient {
	t.Helper()
	client, _ := fakeClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/images/generations" {
			cloud.ServeHTTP(w, r)
			return
		}
		if cloud.attestations.Load() == 0 || r.Header.Get("Authorization") != "Bearer test" || r.Header.Get(NoAliasingHeader) != "true" {
			t.Error("missing preflight or incorrect image request headers")
		}
		if cloud.tee && r.Header.Get("X-Model-Pub-Key") != cloud.a.SigningPublicKey {
			t.Error("missing verified model key")
		}
		respond(w, r)
	}), configure)
	return client
}

func TestImageGenerationV4ModelReceipt(t *testing.T) {
	cloud := newFakeCloud(t)
	cloud.tee = true
	modelKey := keyFromHexSecret(t, Ed25519, hex.EncodeToString(cloud.priv.Seed()), cloud.a.SigningPublicKey)
	client := imageClient(t, cloud, func(w http.ResponseWriter, r *http.Request) {
		wire, err := io.ReadAll(r.Body)
		outer, parseErr := decodeObject(wire)
		ciphertext, _ := outer["encrypted_request"].(string)
		if err != nil || parseErr != nil || len(outer) != 2 || outer["model"] != "canonical/model" || ciphertext == "" ||
			r.Header.Get("X-Encryption-Version") != "4" || r.Header.Get("X-Key-Mode") != "" {
			t.Error("expected an encrypted v4 image request")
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
		_, nonce, input, err := decodeV4RequestFrame(frame)
		fields, parseErr := decodeObject(input)
		if err != nil || parseErr != nil || fields["prompt"] != imageParams().Prompt || fields["size"] != "1024x1024" {
			t.Error("invalid decrypted image request")
			return
		}
		result := map[string]any{"id": "img-1", "created": 1700000000, "data": []any{map[string]string{"b64_json": "AQID"}}}
		encrypted, err := encryptV4Blob(result, Ed25519, replyKey, secret, nonce, [16]byte{}, r.URL.Path, false, e2eeV4FrameKindResponse, 0, true)
		if err != nil {
			t.Error(err)
			return
		}
		response, _ := json.Marshal(map[string]string{"encrypted_response": encrypted})
		cloud.mu.Lock()
		cloud.signatures["img-1"] = cloud.completionSignature(wire, response, true)
		cloud.mu.Unlock()
		writeChunkedResponse(w, response, false, 200)
	}, func(o *InferenceOptions) { o.E2EE, o.E2EEVersion = true, 0 })

	var result *openai.ImagesResponse
	result, err := client.Images.Generate(t.Context(), imageParams())
	if err != nil || len(result.Data) != 1 || result.Data[0].B64JSON != "AQID" {
		t.Fatalf("unexpected image result %v, %v", result, err)
	}
	var id string
	if err := json.Unmarshal([]byte(result.JSON.ExtraFields["id"].Raw()), &id); err != nil || id != "img-1" {
		t.Fatalf("missing receipt ID %q, %v", id, err)
	}
	verified, err := client.VerifyResponse(t.Context(), id)
	if err != nil || verified.SignatureKind != "provider_tee" {
		t.Fatalf("encrypted image receipt: %q, %v", verified.SignatureKind, err)
	}
}

func TestImageGenerationHTTPClientVerifiesOriginalBytes(t *testing.T) {
	const request = `{ "prompt": "A lake", "model": "canonical/model" }`
	const response = `{ "id":"img-1", "created": 1700000000, "data": [{"url":"https://example.com/image.png"}] }`
	for _, suffix := range []string{"", "\n"} {
		cloud := newFakeCloud(t)
		client := imageClient(t, cloud, func(w http.ResponseWriter, r *http.Request) {
			if body, err := io.ReadAll(r.Body); err != nil || string(body) != request || r.Header.Get("X-Encryption-Version") != "" {
				t.Errorf("unexpected plaintext image request %s, %v", body, err)
			}
			cloud.mu.Lock()
			cloud.signatures["img-1"] = cloud.completionSignature([]byte(request), []byte(response), false)
			cloud.mu.Unlock()
			writeChunkedResponse(w, []byte(response+suffix), false, 200)
		}, nil)
		res, err := client.HTTPClient().Post(client.BaseURL()+"images/generations", "application/json", strings.NewReader(request))
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || string(body) != response+suffix {
			t.Fatalf("response bytes changed: %s, %v", body, err)
		}
		receipt, err := client.VerifyResponse(t.Context(), "img-1")
		if suffix != "" {
			requireCode(t, err, "signature.payload_mismatch")
		} else if err != nil || receipt.SignatureKind != "gateway" {
			t.Fatalf("image receipt: %q, %v", receipt.SignatureKind, err)
		}
	}
}

func TestImageGenerationWithoutReceipt(t *testing.T) {
	cloud := newFakeCloud(t)
	cloud.tee = true
	client := imageClient(t, cloud, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Generation-Id", "unrelated")
		writeChunkedResponse(w, []byte(`{"created":1700000000,"data":[{"url":"https://example.com/image.png"}]}`), false, 200)
	}, nil)
	result, err := client.Images.Generate(t.Context(), imageParams())
	if err != nil || len(result.Data) != 1 || result.Data[0].URL != "https://example.com/image.png" {
		t.Fatalf("unexpected image result %v, %v", result, err)
	}
	_, err = client.VerifyResponse(t.Context(), "unrelated")
	requireCode(t, err, "api.completion_not_found")
	if cloud.signatureCalls.Load() != 0 {
		t.Fatal("looked up a signature without a response ID")
	}
}

func TestImageGenerationRejectsInvalidResponses(t *testing.T) {
	for _, tc := range []struct{ media, body string }{
		{"application/json", `{"data":[]}`},
		{"application/json", `{"data":[{"b64_json":"AQID"}],"id":""}`},
		{"text/event-stream", "data: [DONE]\n\n"},
	} {
		client := imageClient(t, newFakeCloud(t), func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", tc.media)
			io.WriteString(w, tc.body)
		}, nil)
		_, err := client.Images.Generate(t.Context(), imageParams())
		var sdk *Error
		if !errors.As(err, &sdk) || sdk.Code != "api.invalid_response" || sdk.Details["path"] != "images/generations" {
			t.Fatalf("expected an invalid image response for %s, got %v", tc.body, err)
		}
	}
}

func TestImageGenerationRejectsUnsupportedBeforeIO(t *testing.T) {
	for _, mode := range []string{"missing-model", "stream", "v3", "ephemeral"} {
		t.Run(mode, func(t *testing.T) {
			cloud := newFakeCloud(t)
			client, _ := fakeClient(t, cloud, func(o *InferenceOptions) {
				switch mode {
				case "v3":
					o.E2EE, o.E2EEVersion = true, E2EEVersion3
				case "ephemeral":
					o.E2EE, o.E2EEVersion, o.ModelKeyMode = true, E2EEVersion4, "ephemeral"
				}
			})
			params := imageParams()
			if mode == "missing-model" {
				params.Model = ""
			}
			_, err := client.Images.Generate(t.Context(), params, option.WithJSONSet("stream", mode == "stream"))
			requireCode(t, err, "api.invalid_input")
			if cloud.attestations.Load() != 0 || cloud.metadata.Load() != 0 {
				t.Fatal("invalid request triggered preflight")
			}
		})
	}
}

func TestImageTransportOnlyAcceptsGatewayGeneration(t *testing.T) {
	client, _ := fakeClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request to %s", r.URL.Path)
	}), nil)
	direct, err := NewDirectInferenceClient(DirectInferenceOptions{ClientOptions: client.options.ClientOptions})
	if err != nil {
		t.Fatal(err)
	}
	defer direct.Close()
	const input = `{"model":"canonical/model","prompt":"A lake"}`
	_, err = direct.HTTPClient().Post(direct.BaseURL()+"images/generations", "application/json", strings.NewReader(input))
	requireCode(t, err, "api.invalid_input")
	_, err = client.HTTPClient().Post(client.BaseURL()+"images/edits", "application/json", strings.NewReader(input))
	requireCode(t, err, "api.invalid_input")
}
