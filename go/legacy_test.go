package nearai

import (
	"context"
	"encoding/json"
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
