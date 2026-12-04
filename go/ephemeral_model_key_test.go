package nearai

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestEphemeralModelKeyBinding(t *testing.T) {
	payload, err := os.ReadFile("../test-fixtures/ephemeral-model-key.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Model, Signer, Nonce string
		ReportData           string `json:"report_data"`
	}
	if err := json.Unmarshal(payload, &fixture); err != nil {
		t.Fatal(err)
	}
	signer, err := hex.DecodeString(fixture.Signer)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := hex.DecodeString(fixture.ReportData)
	if err != nil {
		t.Fatal(err)
	}

	got := ephemeralModelBinding(signer, fixture.Model)
	if !bytes.Equal(got[:], expected[:32]) {
		t.Fatal("report does not match the proxy binding")
	}
	if got == ephemeralModelBinding(signer, "different-model") ||
		got == ephemeralModelBinding(bytes.Repeat([]byte{0x11}, 32), fixture.Model) ||
		bytes.Equal(got[:], signer) {
		t.Fatal("unexpected binding match")
	}
}

func TestEphemeralModeRequiresGatewayV4WithEd25519(t *testing.T) {
	for _, options := range []InferenceOptions{
		{E2EE: true, ModelKeyMode: "ephemeral"},
		{SigningAlgo: ECDSA, E2EE: true, E2EEVersion: E2EEVersion4, ModelKeyMode: "ephemeral"},
		{E2EEVersion: E2EEVersion4, ModelKeyMode: "ephemeral"},
	} {
		if _, err := NewInferenceClient(options); err == nil {
			t.Fatal("invalid ephemeral configuration was accepted")
		}
	}
}
