package nearai

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
)

// Paths are the public wire-field contract, independent of the SDK traversal.
func wireField(t *testing.T, body map[string]any, path string) (map[string]any, string) {
	t.Helper()
	parts := strings.Split(path, ".")
	var current any = body
	for _, part := range parts[:len(parts)-1] {
		if items, ok := current.([]any); ok {
			index, err := strconv.Atoi(part)
			if err != nil || index >= len(items) {
				t.Fatalf("invalid fixture path %s", path)
			}
			current = items[index]
		} else {
			current = current.(map[string]any)[part]
		}
	}
	return current.(map[string]any), parts[len(parts)-1]
}

func TestE2EEChatFieldContract(t *testing.T) {
	const input = `{"model":"model","messages":[{"role":"assistant","content":[{"type":"text","text":"私密问题"}],"reasoning":"reason","reasoning_content":"thought","name":"helper","refusal":"refused","audio":{"data":"audio-bytes","format":"wav"},"tool_calls":[{"id":"call-1","function":{"name":"search","arguments":"{}"}}],"function_call":{"name":"legacy","arguments":"{}"}}],"tools":[{"type":"function","function":{"name":"search","description":"lookup","parameters":{}}}],"tool_choice":{"type":"function","function":{"name":"search"}},"function_call":{"name":"legacy"},"future_option":{"enabled":true}}`
	requestFields := []string{
		"messages.0.content", "messages.0.reasoning", "messages.0.reasoning_content",
		"messages.0.name", "messages.0.refusal", "messages.0.audio.data",
		"messages.0.tool_calls.0.function.name", "messages.0.tool_calls.0.function.arguments",
		"messages.0.function_call.name", "messages.0.function_call.arguments",
		"tools.0.function.name", "tools.0.function.description", "tools.0.function.parameters",
		"tool_choice.function.name", "function_call.name",
	}
	for _, algo := range []SigningAlgo{Ed25519, ECDSA} {
		t.Run(string(algo), func(t *testing.T) {
			modelKey, err := newE2EEKey(algo)
			if err != nil {
				t.Fatal(err)
			}
			request, _ := http.NewRequest("POST", "https://gateway.test/v1/chat/completions", strings.NewReader(input))
			request.Header.Set("Authorization", "Bearer caller")
			request.Header.Set("Content-Digest", "stale")
			request.Header.Set("X-Encryption-Version", "stale")
			prepared, err := PrepareE2EEChatRequestWithVersion(request, ModelKey{SigningAlgo: algo, PublicKey: modelKey.public}, E2EEVersion3)
			if err != nil {
				t.Fatal(err)
			}
			otherRequest, _ := http.NewRequest("POST", request.URL.String(), strings.NewReader(input))
			otherPrepared, err := PrepareE2EEChatRequestWithVersion(otherRequest, ModelKey{SigningAlgo: algo, PublicKey: modelKey.public}, E2EEVersion3)
			if err != nil {
				t.Fatal(err)
			}
			if prepared.Request.Header.Get("X-Client-Pub-Key") == otherPrepared.Request.Header.Get("X-Client-Pub-Key") {
				t.Fatal("requests reused a response decryption key")
			}
			wire, err := io.ReadAll(prepared.Request.Body)
			if err != nil {
				t.Fatal(err)
			}
			var encrypted, restored map[string]any
			if err := json.Unmarshal(wire, &encrypted); err != nil {
				t.Fatal(err)
			}
			aad, err := requestAAD(algo, prepared.Request.Header.Get("X-Client-Pub-Key"))
			if err != nil {
				t.Fatal(err)
			}
			for _, path := range requestFields {
				parent, field := wireField(t, encrypted, path)
				ciphertext, ok := parent[field].(string)
				if !ok {
					t.Fatalf("%s was not encrypted", path)
				}
				plain, err := decryptTextWithAAD(ciphertext, modelKey, fieldAAD(aad, strings.ReplaceAll(path, ".0", "[]")))
				if err != nil || plain == ciphertext {
					t.Fatalf("failed to decrypt %s: %v", path, err)
				}
				parent[field] = plain
				if path == "messages.0.content" || path == "tools.0.function.parameters" {
					var value any
					if err := json.Unmarshal([]byte(plain), &value); err != nil {
						t.Fatal(err)
					}
					parent[field] = value
				}
			}
			if err := json.Unmarshal([]byte(input), &restored); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(encrypted, restored) {
				t.Fatal("decrypted request differs from the original")
			}
			headers := prepared.Request.Header
			if headers.Get("Authorization") != "Bearer caller" || headers.Get("Content-Digest") != "" || headers.Get("X-Signing-Algo") != string(algo) || headers.Get("X-Model-Pub-Key") != modelKey.public || headers.Get("X-Client-Pub-Key") == "" || headers.Get("X-Encrypt-All-Fields") != "true" || prepared.Request.ContentLength != int64(len(wire)) {
				t.Fatal("prepared request has stale framing or wrong encryption headers")
			}
			if headers.Get("X-Encryption-Version") != "3" {
				t.Fatal("incorrect encryption version")
			}

			for _, stream := range []bool{false, true} {
				t.Run(map[bool]string{false: "json", true: "sse"}[stream], func(t *testing.T) {
					field := "message"
					if stream {
						field = "delta"
					}
					plain := `{"id":"completion","choices":[{"FIELD":{"content":"answer","reasoning":"reason","reasoning_content":"thought","refusal":"no","audio":{"data":"audio","format":"wav"},"tool_calls":[{"id":"call-1","function":{"name":"search","arguments":"{}"}}],"function_call":{"name":"legacy","arguments":"{}"}},"logprobs":{"content":[{"token":"a","bytes":[97],"top_logprobs":[{"token":"b","bytes":[98]}]}]}},{"FIELD":{"content":[{"type":"text","text":"part"}]}}],"future_option":true}`
					plain = strings.ReplaceAll(plain, "FIELD", field)
					var expected, payload map[string]any
					if err := json.Unmarshal([]byte(plain), &expected); err != nil {
						t.Fatal(err)
					}
					if err := json.Unmarshal([]byte(plain), &payload); err != nil {
						t.Fatal(err)
					}
					paths := []string{"choices.0.FIELD.content", "choices.0.FIELD.reasoning", "choices.0.FIELD.reasoning_content", "choices.0.FIELD.refusal", "choices.0.FIELD.audio.data", "choices.0.FIELD.tool_calls.0.function.name", "choices.0.FIELD.tool_calls.0.function.arguments", "choices.0.FIELD.function_call.name", "choices.0.FIELD.function_call.arguments", "choices.1.FIELD.content.0.text", "choices.0.logprobs.content.0.token", "choices.0.logprobs.content.0.bytes", "choices.0.logprobs.content.0.top_logprobs.0.token", "choices.0.logprobs.content.0.top_logprobs.0.bytes"}
					if stream {
						for _, obj := range []map[string]any{expected, payload} {
							parent, _ := wireField(t, obj, "choices.0.delta.content")
							parent["nearai_tool_result"] = map[string]any{"output": "tool output"}
						}
						paths = append(paths, "choices.0.delta.nearai_tool_result.output")
					}
					for _, path := range paths {
						parent, name := wireField(t, payload, strings.ReplaceAll(path, "FIELD", field))
						value, ok := parent[name].(string)
						if !ok {
							encoded, _ := json.Marshal(parent[name])
							value = string(encoded)
						}
						parent[name], err = encryptText(value, ModelKey{SigningAlgo: algo, PublicKey: headers.Get("X-Client-Pub-Key")})
						if err != nil {
							t.Fatal(err)
						}
					}
					encoded, _ := json.Marshal(payload)
					var visible []byte
					if stream {
						tail := []byte("\n\ndata: [DONE]\n\ndata: ignored after [DONE]\n\n\xff\xfe")
						wire := append(append([]byte("\ufeffevent: error\nevent: message\nid: event-1\ndata: "), encoded...), tail...)
						source := iotest.OneByteReader(bytes.NewReader(wire))
						reader := prepared.DecryptSSE(io.NopCloser(source))
						visible, err = io.ReadAll(reader)
						reader.Close()
						if err != nil {
							t.Fatal(err)
						}
						if !bytes.HasPrefix(visible, []byte("event: error\nevent: message\nid: event-1\n")) || !bytes.HasSuffix(visible, tail) {
							t.Fatal("SSE controls changed")
						}
						first, _, _ := bytes.Cut(visible, []byte("\n\n"))
						visible = []byte(parseSSEFields(first).data)
					} else {
						visible, err = prepared.DecryptJSON(encoded)
						_, wrongKeyErr := otherPrepared.DecryptJSON(encoded)
						requireCode(t, wrongKeyErr, "e2ee.decryption_failed")
					}
					if err != nil {
						t.Fatal(err)
					}
					var actual map[string]any
					if err := json.Unmarshal(visible, &actual); err != nil {
						t.Fatal(err)
					}
					if !reflect.DeepEqual(actual, expected) {
						t.Fatalf("response fields differ: %s", visible)
					}
				})
			}
		})
	}
}

func TestE2EERequestEncoding(t *testing.T) {
	raw, err := os.ReadFile("../test-fixtures/e2ee-requests.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct {
		InvalidJSON     []struct{ Name, Body, Hex, Reason string }
		InvalidV3Fields []struct {
			Field string
			Body  map[string]any
		}
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	key, err := newE2EEKey(Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []E2EEVersion{E2EEVersion3, E2EEVersion4} {
		label := strconv.Itoa(int(version))
		prepare := func(body []byte) (*PreparedE2EERequest, error) {
			req, err := http.NewRequest("POST", "https://gateway.test/v1/chat/completions", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			return PrepareE2EEChatRequestWithVersion(req, ModelKey{SigningAlgo: Ed25519, PublicKey: key.public}, version)
		}
		if version == E2EEVersion3 {
			for _, tc := range cases.InvalidV3Fields {
				t.Run(label+"/"+tc.Field, func(t *testing.T) {
					tc.Body["model"] = "test-model"
					body, err := json.Marshal(tc.Body)
					if err != nil {
						t.Fatal(err)
					}
					_, err = prepare(body)
					requireCode(t, err, "api.invalid_input")
					var sdk *Error
					if !errors.As(err, &sdk) || sdk.Details["field"] != tc.Field || sdk.Details["reason"] != "unsupported_value" {
						t.Fatalf("malformed field %s: %#v", tc.Field, sdk)
					}
				})
			}
		}
		for _, tc := range cases.InvalidJSON {
			t.Run(label+"/"+tc.Name, func(t *testing.T) {
				body := []byte(tc.Body)
				if tc.Hex != "" {
					var err error
					body, err = hex.DecodeString(tc.Hex)
					if err != nil {
						t.Fatal(err)
					}
				}
				_, err := prepare(body)
				requireCode(t, err, "api.invalid_input")
				var sdk *Error
				if !errors.As(err, &sdk) || sdk.Details["reason"] != tc.Reason {
					t.Fatalf("got %#v, want reason %s", sdk, tc.Reason)
				}
			})
		}
		t.Run(label+"/UTF8", func(t *testing.T) {
			prepared, err := prepare([]byte("\ufeff{\"model\":\"test-model\",\"messages\":[]}"))
			if err != nil {
				t.Fatal(err)
			}
			if got := prepared.Request.Header.Get("X-Encryption-Version"); got != label {
				t.Fatalf("version %q, want %q", got, label)
			}
			_, err = prepared.DecryptJSON([]byte("{\"choices\":[],\"value\":\"\xff\"}"))
			requireCode(t, err, "api.invalid_response")
		})
	}
}

func TestE2EEV4WrongMediaTypeClosesSource(t *testing.T) {
	for _, stream := range []bool{false, true} {
		source := &openSSESource{err: io.EOF}
		media := "text/event-stream"
		if stream {
			media = "application/json"
		}
		x := exchange{
			input:      &inferenceRequest{endpoint: chatEndpoint},
			encryption: &PreparedE2EERequest{version: E2EEVersion4, v4OuterStream: stream},
		}
		_, err := x.receive(&http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {media}}, Body: source})
		requireCode(t, err, "e2ee.decryption_failed")
		if !source.closed || source.reads != 0 || err.(*Error).Details["field"] != "content_type" {
			t.Fatalf("stream %t, closed %t, reads %d, error %#v", stream, source.closed, source.reads, err)
		}
	}
}
