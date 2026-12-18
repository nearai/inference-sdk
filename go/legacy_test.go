package nearai

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestLegacySystemOneKeepsBodyID(t *testing.T) {
	wire, err := os.ReadFile("../test-fixtures/systemone-legacy.json")
	if err != nil {
		t.Fatal(err)
	}
	c, f := systemOneClient(t, false, Ed25519, func(f *systemOneCloud, _ *InferenceOptions) {
		f.id = "receipt-id"
		f.body = string(wire)
	})

	request := SystemOneRequest{Model: "canonical/model", State: "hello",
		Questions: map[string]SystemOneQuestion{"q": {Type: "noul", Instructions: "OK?"}},
	}
	var result SystemOneResult
	result, err = c.CreateSystemOne(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if result.DecisionID != f.id || result.Data.Usage.InputTokens != 1 {
		t.Fatal("unexpected receipt ID or usage")
	}
	answer := result.Data.Answers["q"]
	if answer.Noul == nil || *answer.Noul != 0.8 {
		t.Fatalf("unexpected noul answer: %+v", answer)
	}
	if string(answer.Extra["future"]) != "true" || string(result.Data.Extra["future"]) != "true" {
		t.Fatal("legacy result lost extra fields")
	}
	if result.Data.ID == nil || *result.Data.ID != "body-id" {
		t.Fatal("legacy result lost the body ID")
	}
	if _, err := c.VerifyResponse(context.Background(), result.DecisionID); err != nil {
		t.Fatal(err)
	}
}

func TestLegacySystemOneExactFieldNames(t *testing.T) {
	for _, extraFirst := range []bool{false, true} {
		pair := func(known, extra string) string {
			if extraFirst {
				return extra + "," + known
			}
			return known + "," + extra
		}
		body := `{` + pair(`"id":"body"`, `"ID":"extra"`) + `,"model":"model",
			"usage":{` + pair(`"input_tokens":1`, `"INPUT_TOKENS":2`) + `,"output_tokens":3},
			"answers":{"q":{"type":"box","box":{` + pair(`"top":0.1`, `"TOP":0.2`) + `,
				"bottom":0.9,"left":0,"right":1}}}}`
		data, err := decodeLegacySystemOneResponse([]byte(body), nil)
		if err != nil {
			t.Fatal(err)
		}
		box := data.Answers["q"].Box
		if data.ID == nil || *data.ID != "body" || string(data.Extra["ID"]) != `"extra"` ||
			data.Usage.InputTokens != 1 || string(data.Usage.Extra["INPUT_TOKENS"]) != "2" ||
			box == nil || box.Top != 0.1 || string(box.Extra["TOP"]) != "0.2" {
			t.Errorf("case collision with extraFirst=%t: %+v", extraFirst, data)
		}
	}
}

func TestLegacyJSONMethodsRejectStreaming(t *testing.T) {
	c, _ := fakeClient(t, newFakeCloud(t), nil)
	for _, send := range []func(context.Context, any) (json.RawMessage, error){c.CreateResponse, c.CreateMessage} {
		_, err := send(context.Background(), map[string]any{"model": "canonical/model", "stream": true})
		requireCode(t, err, "api.invalid_input")
	}
}

func TestLegacySelectorReturnsFirstReport(t *testing.T) {
	signer := SigningIdentity{SigningAlgo: Ed25519, SigningAddress: strings.Repeat("ab", 32)}
	items := []VerifiedAttestation{{Signer: signer, InstanceID: "first"}, {Signer: signer, InstanceID: "second"}}
	first, err := FindModelAttestationForSignature(items, CompletionSignature{Kind: "provider_tee", Signer: signer})
	if err != nil || first.InstanceID != "first" {
		t.Fatalf("first matching report: %v, %v", first.InstanceID, err)
	}
}

func TestLegacySystemOneImageReceipt(t *testing.T) {
	raw, err := os.ReadFile("../test-fixtures/systemone-legacy-box.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, confidence := range []string{"absent", "null", "number"} {
		t.Run(confidence, func(t *testing.T) {
			var vector struct {
				Request  SystemOneRequest
				Response struct {
					Model   string                    `json:"model"`
					Answers map[string]map[string]any `json:"answers"`
					Usage   SystemOneUsage            `json:"usage"`
				}
			}
			if err := json.Unmarshal(raw, &vector); err != nil {
				t.Fatal(err)
			}
			vector.Request.Model = "canonical/model"
			region := vector.Response.Answers["region"]
			switch confidence {
			case "null":
				region["confidence"] = nil
			case "number":
				region["confidence"] = 0.82
			}
			c, f := systemOneClient(t, false, Ed25519, func(f *systemOneCloud, _ *InferenceOptions) {
				f.body = string(fixtureJSON(t, vector.Response))
				f.expectedRequest = fixtureJSON(t, vector.Request)
			})
			result, err := c.CreateSystemOne(t.Context(), vector.Request)
			if err != nil {
				t.Fatal(err)
			}
			answer := result.Data.Answers["region"]
			if answer.Box == nil || answer.Type != "box" || answer.Box.Top != 0.31 || answer.Box.Bottom != 0.69 || answer.Box.Left != 0.25 || answer.Box.Right != 0.75 || string(answer.Extra["future"]) != `{"preserved":true}` || string(answer.Box.Extra["future"]) != `"preserved"` {
				t.Fatal("missing Box data")
			}
			if (answer.Confidence != nil) != (confidence == "number") || (answer.Confidence != nil && *answer.Confidence != 0.82) {
				t.Fatal("wrong Box confidence")
			}
			answer.Box.Top = 0
			receipt, err := c.VerifyResponse(t.Context(), result.DecisionID)
			if err != nil || receipt.SignatureKind != "gateway" || f.calls.Load() != 1 {
				t.Fatalf("image receipt: %v", err)
			}
		})
	}
}

func TestLegacySystemOneFailedRequests(t *testing.T) {
	raw, err := os.ReadFile("../test-fixtures/systemone-legacy-invalid-responses.json")
	if err != nil {
		t.Fatal(err)
	}
	failures := map[string]json.RawMessage{
		"status": nil, "missing_id": nil, "invalid_json": json.RawMessage("{"),
	}
	if err := json.Unmarshal(raw, &failures); err != nil {
		t.Fatal(err)
	}
	for failure, body := range failures {
		t.Run(failure, func(t *testing.T) {
			request := map[string]any{"model": "canonical/model", "state": "hello", "questions": map[string]any{"q": map[string]string{"type": "noul", "instructions": "OK?"}}}
			c, f := systemOneClient(t, false, Ed25519, func(f *systemOneCloud, _ *InferenceOptions) {
				switch failure {
				case "status":
					f.status = 429
				case "missing_id":
					f.id = ""
				default:
					f.body = string(body)
				}
			})
			_, err := c.CreateSystemOne(t.Context(), request)
			code := "api.invalid_response"
			if failure == "status" {
				code = "api.http_status"
			}
			requireCode(t, err, code)
			if f.calls.Load() != 1 || f.f.signatureCalls.Load() != 0 {
				t.Fatalf("unexpected error or sends: %v, %d", err, f.calls.Load())
			}
		})
	}
}

func TestLegacySystemOneInvalidRequestBeforePreflight(t *testing.T) {
	raw, err := os.ReadFile("../test-fixtures/systemone-legacy-invalid-requests.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name        string
		E2EE, OHTTP bool
		Fields      map[string]any
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			client, f := systemOneClient(t, false, Ed25519, func(_ *systemOneCloud, opts *InferenceOptions) { opts.E2EE = tc.E2EE; opts.OHTTP = tc.OHTTP })
			request := tc.Fields
			request["state"] = "hello"
			request["questions"] = map[string]any{"q": map[string]string{"type": "noul", "instructions": "OK?"}}
			_, err := client.CreateSystemOne(t.Context(), request)
			requireCode(t, err, "api.invalid_input")
			if f.f.attestations.Load() != 0 || f.f.metadata.Load() != 0 || f.calls.Load() != 0 {
				t.Fatal("unexpected preflight or inference")
			}
		})
	}
}

func TestLegacySystemOneInvalidHeadersBeforePreflight(t *testing.T) {
	for _, headers := range []http.Header{{"Invalid Name": {"value"}}, {"X-Test": {"invalid\nvalue"}}} {
		client, f := systemOneClient(t, false, Ed25519, nil)
		_, err := client.CreateSystemOneWithHeaders(t.Context(), systemOneRequest(), headers)
		requireCode(t, err, "api.invalid_input")
		if f.f.attestations.Load() != 0 || f.f.metadata.Load() != 0 || f.calls.Load() != 0 {
			t.Fatal("invalid request headers triggered a network send")
		}
	}
}

func TestLegacyVerifierFactories(t *testing.T) {
	var intel QuoteVerifier = CreateTDXQuoteVerifier("")
	_, err := intel(t.Context(), "ff")
	requireCode(t, err, "quote.verification_failed")

	var nvidia GPUEvidenceVerifier = CreateGPUEvidenceVerifier(GPUVerifierOptions{})
	requireCode(t, nvidia(t.Context(), "invalid"), "gpu.nras_response_invalid")
}

func TestLegacyVerifiersAreFallbacksPerVendor(t *testing.T) {
	a, q, _ := attestationFixture(t, Ed25519)
	payload := `{"nonce":"` + a.Nonce + `"}`
	a.NvidiaPayload = &payload
	binding := ClientBinding{Nonce: a.Nonce}
	intel := fixedQuote(q)
	nvidia := func(context.Context, string) error { return nil }
	for _, tc := range []struct {
		name                           string
		intel                          IntelCPUVerifier
		nvidia                         NVIDIAGPUVerifier
		wantLegacyIntel, wantLegacyGPU int
	}{
		{"legacy only", nil, nil, 1, 1},
		{"override Intel", intel, nil, 0, 1},
		{"override NVIDIA", nil, nvidia, 1, 0},
		{"override both", intel, nvidia, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			legacyIntel, legacyGPU := 0, 0
			opts := VerificationOptions{
				CPU: CPUVerifiers{Intel: tc.intel},
				GPU: GPUVerifiers{NVIDIA: tc.nvidia},
				QuoteVerifier: func(context.Context, string) (QuoteVerificationResult, error) {
					legacyIntel++
					return q, nil
				},
				GPUVerifier: func(context.Context, string) error {
					legacyGPU++
					return nil
				},
			}
			verified, err := VerifyModelAttestation(t.Context(), a, binding, opts)
			if err != nil || verified.GPUEvidence != "verified" {
				t.Fatalf("verification failed: %v", err)
			}
			if legacyIntel != tc.wantLegacyIntel || legacyGPU != tc.wantLegacyGPU {
				t.Fatalf("unexpected legacy calls: Intel %d, NVIDIA %d", legacyIntel, legacyGPU)
			}
		})
	}
}

func TestLegacyVerifiersConflictWithCollateral(t *testing.T) {
	a, q, _ := attestationFixture(t, Ed25519)
	for _, opts := range []VerificationOptions{
		{QuoteVerifier: fixedQuote(q)},
		{GPUVerifier: func(context.Context, string) error { return nil }},
	} {
		opts.Collateral = &ModelCollateral{CPU: localFixtureQuote{q}}
		_, err := VerifyModelAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, opts)
		requireCode(t, err, "input.invalid")
	}
}
