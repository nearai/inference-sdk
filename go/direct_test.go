package nearai

import (
	"crypto/ed25519"
	"encoding/hex"
	"net/http/httptest"
	"testing"
)

func TestDirectSharedSignerDoesNotAttributeInstance(t *testing.T) {
	a, _, priv := attestationFixture(t, Ed25519)
	request := []byte(`{"model":"canonical/model"}`)
	response := []byte(`{"id":"chat"}`)
	text := "canonical/model:" + hashText(request) + ":" + hashText(response)
	sig := CompletionSignature{"provider_tee", text, hex.EncodeToString(ed25519.Sign(priv, []byte(text))), a.Signer}
	items := []VerifiedAttestation{{Signer: a.Signer, InstanceID: "one"}, {Signer: a.Signer, InstanceID: "two"}}
	reports, e := VerifyDirectModelResponse(request, response, sig, items)
	if e != nil {
		t.Fatal(e)
	}
	if len(reports) != 2 || reports[0].InstanceID != "one" || reports[1].InstanceID != "two" {
		t.Fatal("expected both reports sharing the signer")
	}
}

func directChatClient(t *testing.T, invalid bool) (*DirectInferenceClient, *fakeCloud) {
	t.Helper()
	f := newFakeCloud(t)
	f.tee, f.direct = true, true
	f.sharedModel, f.badSharedModel = true, invalid
	server := httptest.NewServer(f)
	t.Cleanup(server.Close)
	client, err := NewDirectInferenceClient(DirectInferenceOptions{
		ClientOptions:     ClientOptions{APIKey: "test", BaseURL: server.URL + "/v1"},
		ModelVerification: VerificationOptions{QuoteVerifier: fakeQuote},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client, f
}

func TestDirectDefaultPlaintextChatAndReceipt(t *testing.T) {
	c, f := directChatClient(t, false)
	completion, err := c.Chat.Completions.New(t.Context(), typedChatRequest())
	if err != nil {
		t.Fatal(err)
	}
	if len(completion.Choices) == 0 || completion.Choices[0].Message.Content != "answer" {
		t.Fatal("missing plaintext answer")
	}
	receipt, err := c.VerifyResponse(t.Context(), completion.ID)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.ID != completion.ID || receipt.SignatureKind != "provider_tee" || len(receipt.Attestations) != 2 || f.attestations.Load() != 1 || f.chats.Load() != 1 {
		t.Fatal("expected verified Direct Chat receipt after one send")
	}
}

func TestDirectRejectsInvalidAttestationBeforeChat(t *testing.T) {
	c, f := directChatClient(t, true)
	_, err := c.Chat.Completions.New(t.Context(), typedChatRequest())
	requireCode(t, err, "policy.debug_enabled")
	if f.chats.Load() != 0 {
		t.Fatal("expected attestation rejection before Chat")
	}
}
