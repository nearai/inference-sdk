package nearai

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestLegacySystemOneKeepsBodyID(t *testing.T) {
	c, _ := systemOneClient(t, false, Ed25519, func(f *systemOneCloud, _ *InferenceOptions) {
		f.body = `{"id":"body-id","future":true,"model":"canonical/model","answers":{},"usage":{"input_tokens":1,"output_tokens":1}}`
	})
	var request SystemOneRequest = systemOneRequest()
	var result SystemOneResult
	result, err := c.CreateSystemOne(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if result.Data.ID == nil || *result.Data.ID != "body-id" {
		t.Fatal("legacy result lost the body ID")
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
