package nearai

import (
	"context"
	"encoding/json"
	"testing"
)

func TestLegacySystemOneKeepsBodyFields(t *testing.T) {
	c, _ := systemOneClient(t, false, Ed25519, func(f *systemOneCloud, _ *InferenceOptions) {
		f.body = `{"id":"body-id","future":true,"model":"canonical/model","answers":{},"usage":{"input_tokens":1,"output_tokens":1}}`
	})
	result, err := c.CreateSystemOne(context.Background(), systemOneRequest())
	if err != nil {
		t.Fatal(err)
	}
	if result.Data.ID == nil || *result.Data.ID != "body-id" || string(result.Data.Extra["future"]) != "true" {
		t.Fatal("legacy result lost the original response fields")
	}
}

func TestLegacyJSONMethodsRejectStreaming(t *testing.T) {
	c, _ := fakeClient(t, newFakeCloud(t), nil)
	for _, send := range []func(context.Context, any) (json.RawMessage, error){c.CreateResponse, c.CreateMessage} {
		_, err := send(context.Background(), map[string]any{"model": "canonical/model", "stream": true})
		requireCode(t, err, "api.invalid_input")
	}
}
