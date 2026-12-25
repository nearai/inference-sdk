package nearai

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type v4Fixture struct {
	RawJSONResponse          string                    `json:"raw_json_response"`
	RawStreamEvent           string                    `json:"raw_stream_event"`
	Version                  int                       `json:"version"`
	PadmeCases               []v4PadmeCase             `json:"padme_cases"`
	NonContributoryX25519Hex string                    `json:"non_contributory_x25519_pub_hex"`
	Suites                   map[string]v4SuiteFixture `json:"suites"`
}

type v4PadmeCase struct {
	Input      int `json:"input"`
	Padme      int `json:"padme"`
	ReqPadded  int `json:"req_padded"`
	RespPadded int `json:"resp_padded"`
}

type v4FrameFixture struct {
	FrameKind      byte           `json:"frame_kind"`
	ChunkSeq       uint64         `json:"chunk_seq"`
	IsFinal        bool           `json:"is_final"`
	ResponseKeyHex string         `json:"response_key_hex"`
	AADHex         string         `json:"aad_hex"`
	Plaintext      map[string]any `json:"plaintext"`
	CiphertextHex  string         `json:"ciphertext_hex"`
}

type v4RequestFixture struct {
	Stream          bool           `json:"stream"`
	InnerJSON       map[string]any `json:"inner_json"`
	AADHex          string         `json:"aad_hex"`
	SharedSecretHex string         `json:"shared_secret_hex"`
	CiphertextHex   string         `json:"ciphertext_hex"`
}

type v4SuiteFixture struct {
	SigningAlgo          SigningAlgo      `json:"signing_algo"`
	SuiteID              byte             `json:"suite_id"`
	ModelPrivateKeyHex   string           `json:"model_private_key_hex"`
	ModelPublicKeyHex    string           `json:"model_public_key_hex"`
	ClientPrivateKeyHex  string           `json:"client_private_key_hex"`
	ClientPublicKeyHex   string           `json:"client_public_key_header_hex"`
	CanonicalReplyKeyHex string           `json:"canonical_reply_public_key_hex"`
	EndpointPath         string           `json:"endpoint_path"`
	Model                string           `json:"model"`
	UnixSecs             uint64           `json:"unix_secs"`
	RequestNonceHex      string           `json:"request_nonce_hex"`
	ResponseSaltHex      string           `json:"response_salt_hex"`
	Request              v4RequestFixture `json:"request"`
	JSONResponse         v4FrameFixture   `json:"json_response"`
	StreamRequest        v4RequestFixture `json:"stream_request"`
	SSE                  struct {
		ResponseKeyHex string           `json:"response_key_hex"`
		Events         []v4FrameFixture `json:"events"`
		End            v4FrameFixture   `json:"end"`
		Abort          v4FrameFixture   `json:"abort"`
	} `json:"sse"`
}

func loadV4Fixture(t *testing.T) v4Fixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "test-fixtures", "e2ee-v4.json"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var fx v4Fixture
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&fx); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	return fx
}

func keyFromHexSecret(t *testing.T, algo SigningAlgo, secretHex, publicHex string) e2eeKey {
	t.Helper()
	raw, err := hex.DecodeString(secretHex)
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}
	if algo == ECDSA {
		return e2eeKey{algo: ECDSA, public: publicHex, secret: raw}
	}
	priv := ed25519.NewKeyFromSeed(raw)
	h := sha512.Sum512(priv.Seed())
	secret := append([]byte(nil), h[:32]...)
	secret[0] &= 248
	secret[31] &= 127
	secret[31] |= 64
	return e2eeKey{algo: Ed25519, public: publicHex, secret: secret}
}

func TestE2EEV4PadmeAndFraming(t *testing.T) {
	fx := loadV4Fixture(t)
	for _, pv := range fx.PadmeCases {
		if got := padmeLen(pv.Input); got != pv.Padme {
			t.Fatalf("padmeLen(%d) = %d, want %d", pv.Input, got, pv.Padme)
		}
		if got := paddedFrameLen(pv.Input, e2eeV4RequestMinPadBlock); got != pv.ReqPadded {
			t.Fatalf("req paddedFrameLen(%d) = %d, want %d", pv.Input, got, pv.ReqPadded)
		}
		if got := paddedFrameLen(pv.Input, e2eeV4RespMinPadBlock); got != pv.RespPadded {
			t.Fatalf("resp paddedFrameLen(%d) = %d, want %d", pv.Input, got, pv.RespPadded)
		}
	}

	var nonce [16]byte
	for i := range nonce {
		nonce[i] = 0xaa
	}
	reqFrame, err := encodeV4RequestFrame(1700000000, nonce, []byte(`{"model":"m"}`))
	if err != nil {
		t.Fatalf("encode req: %v", err)
	}
	badPad := append([]byte(nil), reqFrame...)
	badPad[len(badPad)-1] = 1
	if _, _, _, err := decodeV4RequestFrame(badPad); err == nil {
		t.Fatalf("expected non-zero request padding to fail")
	}
	if _, _, _, err := decodeV4RequestFrame(append(append([]byte(nil), reqFrame...), 0)); err == nil {
		t.Fatalf("expected non-canonical request Padme length to fail")
	}

	respFrame, err := encodeV4ResponseFrame([]byte(`{}`))
	if err != nil {
		t.Fatalf("encode resp: %v", err)
	}
	badResp := append([]byte(nil), respFrame...)
	badResp[len(badResp)-1] = 1
	if _, err := decodeV4ResponseFrame(badResp); err == nil {
		t.Fatalf("expected non-zero response padding to fail")
	}
	if _, err := decodeV4ResponseFrame(append(append([]byte(nil), respFrame...), 0)); err == nil {
		t.Fatalf("expected non-canonical response Padme length to fail")
	}

	// Non-contributory all-zero X25519 ephemeral key must fail.
	ed := fx.Suites["ed25519"]
	modelKey := keyFromHexSecret(t, Ed25519, ed.ModelPrivateKeyHex, ed.ModelPublicKeyHex)
	badCT := fx.NonContributoryX25519Hex + strings.Repeat("01", 24) + strings.Repeat("02", 16)
	if _, _, err := decryptBytesWithAADAndSharedSecret(badCT, modelKey, nil); err == nil {
		t.Fatalf("expected non-contributory X25519 key to fail")
	}

	// Invalid E2EEVersion must fail at client creation and request preparation.
	if _, err := NewInferenceClient(InferenceOptions{E2EE: true, E2EEVersion: E2EEVersion(99)}); err == nil {
		t.Fatalf("expected invalid E2EEVersion to fail NewInferenceClient")
	}
	req, _ := http.NewRequest("POST", "https://example.test/v1/chat/completions", strings.NewReader(`{"model":"m"}`))
	if _, err := PrepareE2EEChatRequestWithVersion(req, ModelKey{SigningAlgo: Ed25519, PublicKey: ed.ModelPublicKeyHex}, E2EEVersion(99)); err == nil {
		t.Fatalf("expected invalid E2EEVersion to fail PrepareE2EEChatRequestWithVersion")
	}
}

func TestE2EEV4SharedVectorsAndRoundTrip(t *testing.T) {
	fx := loadV4Fixture(t)
	for _, suiteName := range []string{"ecdsa", "ed25519"} {
		suite := fx.Suites[suiteName]
		t.Run(suiteName, func(t *testing.T) {
			modelKey := keyFromHexSecret(t, suite.SigningAlgo, suite.ModelPrivateKeyHex, suite.ModelPublicKeyHex)
			nonceBytes, _ := hex.DecodeString(suite.RequestNonceHex)
			saltBytes, _ := hex.DecodeString(suite.ResponseSaltHex)
			var reqNonce, respSalt [16]byte
			copy(reqNonce[:], nonceBytes)
			copy(respSalt[:], saltBytes)

			// 1. Non-streaming request & json_response vector
			reqAAD, err := buildV4RequestAAD(suite.SigningAlgo, suite.ClientPublicKeyHex, suite.EndpointPath, suite.Model, suite.Request.Stream)
			if err != nil {
				t.Fatalf("buildV4RequestAAD: %v", err)
			}
			if hex.EncodeToString(reqAAD) != suite.Request.AADHex {
				t.Fatalf("request AAD mismatch")
			}
			reqFrame, reqSecret, err := decryptBytesWithAADAndSharedSecret(suite.Request.CiphertextHex, modelKey, reqAAD)
			if err != nil {
				t.Fatalf("decrypt request: %v", err)
			}
			if hex.EncodeToString(reqSecret) != suite.Request.SharedSecretHex {
				t.Fatalf("shared secret mismatch")
			}
			unixSecs, gotNonce, innerBytes, err := decodeV4RequestFrame(reqFrame)
			if err != nil {
				t.Fatalf("decode request frame: %v", err)
			}
			if unixSecs != suite.UnixSecs || gotNonce != reqNonce {
				t.Fatalf("request header mismatch")
			}
			gotInner, err := decodeObject(innerBytes)
			if err != nil || !reflect.DeepEqual(gotInner, suite.Request.InnerJSON) {
				t.Fatalf("inner json mismatch: %v", err)
			}

			jr := suite.JSONResponse
			respKey, err := deriveV4ResponseKey(reqSecret, respSalt[:], suite.SigningAlgo, suite.ClientPublicKeyHex, reqNonce)
			if err != nil || hex.EncodeToString(respKey) != jr.ResponseKeyHex {
				t.Fatalf("json response key mismatch: %v", err)
			}
			respAAD, err := buildV4ResponseAAD(suite.SigningAlgo, suite.ClientPublicKeyHex, reqNonce, respSalt[:], suite.EndpointPath, false, jr.FrameKind, jr.ChunkSeq, jr.IsFinal)
			if err != nil || hex.EncodeToString(respAAD) != jr.AADHex {
				t.Fatalf("json response AAD mismatch: %v", err)
			}
			payload, gotSalt, err := decryptV4Payload(jr.CiphertextHex, suite.SigningAlgo, suite.ClientPublicKeyHex, reqSecret, reqNonce, suite.EndpointPath, false, jr.FrameKind, jr.ChunkSeq, jr.IsFinal, nil)
			if err != nil || gotSalt != respSalt || !reflect.DeepEqual(payload.fields, jr.Plaintext) {
				t.Fatalf("json response decrypt mismatch: %v", err)
			}
			if _, _, err := decryptV4Payload(jr.CiphertextHex, suite.SigningAlgo, suite.ClientPublicKeyHex, reqSecret, reqNonce, "/v1/embeddings", false, jr.FrameKind, jr.ChunkSeq, jr.IsFinal, nil); err == nil {
				t.Fatalf("expected wrong endpointPath to fail")
			}

			// 2. Streaming request & SSE vectors (events, end, abort)
			streamAAD, err := buildV4RequestAAD(suite.SigningAlgo, suite.ClientPublicKeyHex, suite.EndpointPath, suite.Model, true)
			if err != nil || hex.EncodeToString(streamAAD) != suite.StreamRequest.AADHex {
				t.Fatalf("stream request AAD mismatch: %v", err)
			}
			_, streamSecret, err := decryptBytesWithAADAndSharedSecret(suite.StreamRequest.CiphertextHex, modelKey, streamAAD)
			if err != nil || hex.EncodeToString(streamSecret) != suite.StreamRequest.SharedSecretHex {
				t.Fatalf("stream shared secret mismatch: %v", err)
			}
			sseKey, err := deriveV4ResponseKey(streamSecret, respSalt[:], suite.SigningAlgo, suite.ClientPublicKeyHex, reqNonce)
			if err != nil || hex.EncodeToString(sseKey) != suite.SSE.ResponseKeyHex {
				t.Fatalf("sse response key mismatch: %v", err)
			}
			frames := append(append([]v4FrameFixture{}, suite.SSE.Events...), suite.SSE.End, suite.SSE.Abort)
			for _, fv := range frames {
				aad, err := buildV4ResponseAAD(suite.SigningAlgo, suite.ClientPublicKeyHex, reqNonce, respSalt[:], suite.EndpointPath, true, fv.FrameKind, fv.ChunkSeq, fv.IsFinal)
				if err != nil || hex.EncodeToString(aad) != fv.AADHex {
					t.Fatalf("sse AAD mismatch: %v", err)
				}
				got, _, err := decryptV4Payload(fv.CiphertextHex, suite.SigningAlgo, suite.ClientPublicKeyHex, streamSecret, reqNonce, suite.EndpointPath, true, fv.FrameKind, fv.ChunkSeq, fv.IsFinal, &respSalt)
				if err != nil || !reflect.DeepEqual(got.fields, fv.Plaintext) {
					t.Fatalf("sse decrypt mismatch: %v", err)
				}
			}

			// 3. Round-trip with explicit prefixed endpointPath normalization + malicious JSON checks
			pubModel := ModelKey{SigningAlgo: suite.SigningAlgo, PublicKey: suite.ModelPublicKeyHex}
			jsonReq, _ := http.NewRequest("POST", "https://example.test/api/v1/chat/completions", strings.NewReader(`{"model":"test-model","stream":null,"messages":[{"role":"user","content":"secret"}]}`))
			preparedJSON, err := PrepareE2EEV4Request(jsonReq, pubModel, "/api/v1/chat/completions")
			if err != nil {
				t.Fatalf("PrepareE2EEV4Request json: %v", err)
			}
			wireReqBytes, _ := io.ReadAll(preparedJSON.Request.Body)
			wireReqObj, _ := decodeObject(wireReqBytes)
			replyPub := preparedJSON.Request.Header.Get("X-Client-Pub-Key")
			decAAD, _ := buildV4RequestAAD(suite.SigningAlgo, replyPub, "/v1/chat/completions", "test-model", false)
			decFrame, decSecret, err := decryptBytesWithAADAndSharedSecret(wireReqObj["encrypted_request"].(string), modelKey, decAAD)
			if err != nil {
				t.Fatalf("decrypt roundtrip json req: %v", err)
			}
			_, decNonce, _, err := decodeV4RequestFrame(decFrame)
			if err != nil {
				t.Fatalf("decode roundtrip req frame: %v", err)
			}
			var jsonSalt [16]byte
			_, _ = rand.Read(jsonSalt[:])
			innerResp := map[string]any{
				"id":     "chatcmpl-real",
				"object": "chat.completion",
				"model":  "test-model",
				"choices": []any{
					map[string]any{"index": json.Number("0"), "message": map[string]any{"role": "assistant", "content": "ok"}},
				},
			}
			encResp, err := encryptV4Blob(innerResp, suite.SigningAlgo, replyPub, decSecret, decNonce, jsonSalt, "/v1/chat/completions", false, e2eeV4FrameKindResponse, 0, true)
			if err != nil {
				t.Fatalf("encryptV4Blob json: %v", err)
			}
			// Allowed outer metadata must NOT leak into decrypted JSON output; matching id succeeds.
			wireJSON, _ := json.Marshal(map[string]any{
				"id":                 "chatcmpl-real",
				"model":              "outer-model-override",
				"encrypted_response": encResp,
			})
			plainJSON, err := preparedJSON.DecryptJSON(wireJSON)
			if err != nil {
				t.Fatalf("DecryptJSON: %v", err)
			}
			plainObj, _ := decodeObject(plainJSON)
			if plainObj["id"] != "chatcmpl-real" || plainObj["model"] != "test-model" {
				t.Fatalf("outer metadata leaked into decrypted JSON: %v", plainObj)
			}
			t.Run("raw JSON", func(t *testing.T) {
				ct, err := encryptV4Blob([]byte(fx.RawJSONResponse), suite.SigningAlgo, replyPub, decSecret, decNonce, jsonSalt, "/v1/chat/completions", false, e2eeV4FrameKindResponse, 0, true)
				if err != nil {
					t.Fatal(err)
				}
				wire, _ := json.Marshal(map[string]any{"id": "img-big-seed", "encrypted_response": ct})
				got, err := preparedJSON.DecryptJSON(wire)
				if err != nil || string(got) != fx.RawJSONResponse {
					t.Fatalf("authenticated JSON changed: %q, %v", got, err)
				}
			})
			// Omitted outer id also succeeds.
			wireOmittedID, _ := json.Marshal(map[string]any{
				"encrypted_response": encResp,
			})
			if _, err := preparedJSON.DecryptJSON(wireOmittedID); err != nil {
				t.Fatalf("DecryptJSON without outer id: %v", err)
			}
			// Malicious JSON responses must fail closed.
			for _, bad := range []map[string]any{
				{"encrypted_response": encResp, "choices": []any{}},
				{"choices": []any{map[string]any{"index": 0, "message": map[string]any{"content": "forged"}}}},
				{"encrypted_response": encResp, "error": map[string]any{"message": "forged"}},
				{"id": "chatcmpl-real"},
				{"id": "tampered-outer", "encrypted_response": encResp},
				{"untrusted_extra": "evil", "encrypted_response": encResp},
			} {
				b, _ := json.Marshal(bad)
				_, err := preparedJSON.DecryptJSON(b)
				requireCode(t, err, "e2ee.decryption_failed")
			}

			// 4. Streaming SSE round-trip + malicious SSE + authenticated encrypted_abort
			sseReq, _ := http.NewRequest("POST", "https://example.test/v1/chat/completions", strings.NewReader(`{"model":"test-model","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
			preparedSSE, err := PrepareE2EEChatRequest(sseReq, pubModel)
			if err != nil {
				t.Fatalf("PrepareE2EEChatRequest sse: %v", err)
			}
			// Streaming request must reject DecryptJSON.
			if _, err := preparedSSE.DecryptJSON(wireJSON); err == nil {
				t.Fatalf("expected streaming request to reject DecryptJSON")
			}
			wireSSEBytes, _ := io.ReadAll(preparedSSE.Request.Body)
			wireSSEObj, _ := decodeObject(wireSSEBytes)
			sseReplyPub := preparedSSE.Request.Header.Get("X-Client-Pub-Key")
			sseReqAAD, _ := buildV4RequestAAD(suite.SigningAlgo, sseReplyPub, "/v1/chat/completions", "test-model", true)
			sseFrame, sseSecret, err := decryptBytesWithAADAndSharedSecret(wireSSEObj["encrypted_request"].(string), modelKey, sseReqAAD)
			if err != nil {
				t.Fatalf("decrypt sse req: %v", err)
			}
			_, sseNonce, _, _ := decodeV4RequestFrame(sseFrame)
			var sseSalt [16]byte
			_, _ = rand.Read(sseSalt[:])

			ev0, err := encryptV4Blob(map[string]any{
				"id":      "c1",
				"object":  "chat.completion.chunk",
				"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"content": "Hi"}}},
			}, suite.SigningAlgo, sseReplyPub, sseSecret, sseNonce, sseSalt, "/v1/chat/completions", true, e2eeV4FrameKindStreamEvent, 0, false)
			if err != nil {
				t.Fatalf("encrypt ev0: %v", err)
			}
			end1, err := encryptV4Blob(map[string]any{"chunk_count": 1}, suite.SigningAlgo, sseReplyPub, sseSecret, sseNonce, sseSalt, "/v1/chat/completions", true, e2eeV4FrameKindStreamEnd, 1, true)
			if err != nil {
				t.Fatalf("encrypt end1: %v", err)
			}

			fullSSE := ": keep-alive\n\n" +
				`data: {"id":"c1","model":"outer-model","encrypted_event":"` + ev0 + `"}` + "\n\n" +
				`data: {"id":"c1","encrypted_end":"` + end1 + `"}` + "\n\n" +
				"data: [DONE]\n\n"
			decSSE, err := io.ReadAll(preparedSSE.DecryptSSE(io.NopCloser(strings.NewReader(fullSSE))))
			if err != nil {
				t.Fatalf("DecryptSSE: %v", err)
			}
			sText := string(decSSE)
			if !strings.Contains(sText, `"content":"Hi"`) || strings.Contains(sText, "outer-model") || strings.Contains(sText, "encrypted_end") || !strings.Contains(sText, "data: [DONE]") {
				t.Fatalf("unexpected decrypted SSE: %s", sText)
			}

			t.Run("raw SSE", func(t *testing.T) {
				ct, err := encryptV4Blob([]byte(fx.RawStreamEvent), suite.SigningAlgo, sseReplyPub, sseSecret, sseNonce, sseSalt, "/v1/chat/completions", true, e2eeV4FrameKindStreamEvent, 0, false)
				if err != nil {
					t.Fatal(err)
				}
				wire := "data: {\"encrypted_event\":\"" + ct + "\"}\r\n\r\n" +
					"data: {\"encrypted_end\":\"" + end1 + "\"}\n\ndata: [DONE]"
				got, err := io.ReadAll(preparedSSE.DecryptSSE(io.NopCloser(strings.NewReader(wire))))
				want := "data: " + strings.ReplaceAll(fx.RawStreamEvent, "\r\n", "\ndata: ") + "\n\ndata: [DONE]\n\n"
				if err != nil || string(got) != want {
					t.Fatalf("authenticated event changed: %q, %v", got, err)
				}
			})

			wrongCountEnd, _ := encryptV4Blob(map[string]any{"chunk_count": 99}, suite.SigningAlgo, sseReplyPub, sseSecret, sseNonce, sseSalt, "/v1/chat/completions", true, e2eeV4FrameKindStreamEnd, 1, true)
			incompleteAbort, _ := encryptV4Blob(map[string]any{
				"chunk_count": 1,
				"error": map[string]any{
					"message": "boom",
					"type":    "upstream_error",
				},
			}, suite.SigningAlgo, sseReplyPub, sseSecret, sseNonce, sseSalt, "/v1/chat/completions", true, e2eeV4FrameKindStreamAbort, 1, true)
			var otherSalt [16]byte
			_, _ = rand.Read(otherSalt[:])
			splicedEnd, _ := encryptV4Blob(map[string]any{"chunk_count": 1}, suite.SigningAlgo, sseReplyPub, sseSecret, sseNonce, otherSalt, "/v1/chat/completions", true, e2eeV4FrameKindStreamEnd, 1, true)

			for _, badSSE := range []string{
				"data:\n\n" + fullSSE,
				`data: {"encrypted_event":"` + ev0 + `"}` + "\n\ndata: [DONE]\n\n",
				`data: {"encrypted_event":"` + ev0 + `"}` + "\n\n",
				`data: {"encrypted_event":"` + ev0 + `"}` + "\n\n" + `data: {"encrypted_end":"` + end1 + `"}` + "\n\n",
				`data: {"id":"outer-tamper","encrypted_event":"` + ev0 + `"}` + "\n\n" + `data: {"encrypted_end":"` + end1 + `"}` + "\n\ndata: [DONE]\n\n",
				`data: {"id":"c1","encrypted_event":"` + ev0 + `"}` + "\n\n" + `data: {"id":"wrong-end-id","encrypted_end":"` + end1 + `"}` + "\n\ndata: [DONE]\n\n",
				`data: {"encrypted_event":"` + ev0 + `","untrusted_extra":1}` + "\n\n" + `data: {"encrypted_end":"` + end1 + `"}` + "\n\ndata: [DONE]\n\n",
				`data: {"encrypted_event":"` + ev0 + `"}` + "\n\nevent: error\n" + `data: {"error":{"message":"forged"}}` + "\n\n",
				`data: {"encrypted_event":"` + ev0 + `"}` + "\n\n" + `data: {"error":{"message":"forged"}}` + "\n\n",
				`data: {"encrypted_event":"` + ev0 + `","choices":[]}` + "\n\n" + `data: {"encrypted_end":"` + end1 + `"}` + "\n\ndata: [DONE]\n\n",
				`data: {"encrypted_event":"` + ev0 + `"}` + "\n\n" + `data: {"encrypted_end":"` + wrongCountEnd + `"}` + "\n\ndata: [DONE]\n\n",
				`data: {"encrypted_event":"` + ev0 + `"}` + "\n\n" + `data: {"encrypted_abort":"` + incompleteAbort + `"}` + "\n\ndata: [DONE]\n\n",
				`data: {"encrypted_event":"` + ev0 + `"}` + "\n\n" + `data: {"encrypted_end":"` + splicedEnd + `"}` + "\n\ndata: [DONE]\n\n",
				`data: {"encrypted_event":"` + ev0 + `"}` + "\n\n" + `data: {"encrypted_end":"` + end1 + `"}` + "\n\ndata: [DONE]\n\ntrailing garbage",
			} {
				visible, err := io.ReadAll(preparedSSE.DecryptSSE(io.NopCloser(strings.NewReader(badSSE))))
				requireCode(t, err, "e2ee.decryption_failed")
				if bytes.Contains(visible, []byte("[DONE]")) {
					t.Fatal("invalid stream exposed the terminal marker")
				}
			}

			// Authenticated encrypted_abort returns structured Error{Code: "api.stream_aborted"}
			abort1, err := encryptV4Blob(map[string]any{
				"chunk_count": 1,
				"error": map[string]any{
					"message": "Upstream request failed",
					"type":    "upstream_error",
					"code":    502,
				},
			}, suite.SigningAlgo, sseReplyPub, sseSecret, sseNonce, sseSalt, "/v1/chat/completions", true, e2eeV4FrameKindStreamAbort, 1, true)
			if err != nil {
				t.Fatalf("encrypt abort1: %v", err)
			}
			abortSSE := `data: {"encrypted_event":"` + ev0 + `"}` + "\n\n" +
				`data: {"encrypted_abort":"` + abort1 + `"}` + "\n\n" +
				"data: [DONE]\n\n"
			_, err = io.ReadAll(preparedSSE.DecryptSSE(io.NopCloser(strings.NewReader(abortSSE))))
			var sdkErr *Error
			if !errors.As(err, &sdkErr) || sdkErr.Code != "api.stream_aborted" {
				t.Fatalf("expected api.stream_aborted, got %v", err)
			}
			if sdkErr.Details["providerErrorCode"] != "502" || sdkErr.Details["providerErrorType"] != "upstream_error" || sdkErr.Details["providerMessage"] != "Upstream request failed" {
				t.Fatalf("unexpected abort details: %v", sdkErr.Details)
			}
		})
	}
}

func encryptV4Blob(
	payload any,
	algo SigningAlgo,
	replyPublic string,
	sharedSecret []byte,
	requestNonce [16]byte,
	responseSalt [16]byte,
	endpointPath string,
	outerStream bool,
	frameKind byte,
	chunkSeq uint64,
	isFinal bool,
) (string, error) {
	respKey, err := deriveV4ResponseKey(sharedSecret, responseSalt[:], algo, replyPublic, requestNonce)
	if err != nil {
		return "", err
	}
	aad, err := buildV4ResponseAAD(algo, replyPublic, requestNonce, responseSalt[:], endpointPath, outerStream, frameKind, chunkSeq, isFinal)
	if err != nil {
		return "", err
	}
	rawJSON, ok := payload.([]byte)
	if !ok {
		rawJSON, err = json.Marshal(payload)
		if err != nil {
			return "", err
		}
	}
	frame, err := encodeV4ResponseFrame(rawJSON)
	if err != nil {
		return "", err
	}
	aead, err := symmetricAEAD(algo, respKey)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := make([]byte, 0, e2eeV4ResponseSaltLen+len(nonce)+len(frame)+e2eeV4AuthTagLen)
	out = append(out, responseSalt[:]...)
	out = append(out, nonce...)
	out = aead.Seal(out, nonce, frame, aad)
	return hex.EncodeToString(out), nil
}
