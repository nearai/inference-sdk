package nearai

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cloudflare/circl/hpke"
)

func TestDirectOHTTPSelectsServingSigner(t *testing.T)           { testDirectRoute(t, true, false) }
func TestDirectDeploymentVerifierChecksEveryReport(t *testing.T) { testDirectRoute(t, false, true) }
func testDirectRoute(t *testing.T, ohttp, sharedSigner bool) {
	a, qa, _ := attestationFixture(t, Ed25519)
	b, qb, priv := attestationFixture(t, Ed25519)
	a.InstanceID, b.InstanceID = "other", "serving"
	if sharedSigner {
		a.Signer, a.SigningPublicKey = b.Signer, b.SigningPublicKey
		copy(qa.ReportData[:32], qb.ReportData[:32])
	}
	request := []byte(`{"model":"canonical/model"}`)
	response := []byte(`{"id":"chat"}`)
	text := "canonical/model:" + hashText(request) + ":" + hashText(response)
	pub, _, e := hpke.KEM_X25519_HKDF_SHA256.Scheme().GenerateKeyPair()
	if e != nil {
		t.Fatal(e)
	}
	pk, _ := pub.MarshalBinary()
	config := append([]byte{1, 0, 32}, pk...)
	config = append(config, 0, 4, 0, 1, 0, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/signature/chat" {
			json.NewEncoder(w).Encode(map[string]any{
				"text": text, "signature": hex.EncodeToString(ed25519.Sign(priv, []byte(text))),
				"signing_algo": "ed25519", "signing_address": b.Signer.SigningAddress,
			})
			return
		}
		if r.URL.Query().Get("include_tls_fingerprint") != "false" {
			t.Error("direct TLS must be disabled")
		}
		n := r.URL.Query().Get("nonce")
		makeReport := func(a Attestation, q QuoteVerificationResult) map[string]any {
			q.ReportData = append([]byte(nil), q.ReportData...)
			nonce, _ := unhex(n)
			copy(q.ReportData[32:], nonce)
			encoded, _ := json.Marshal(q)
			return map[string]any{
				"model_name":         "canonical/model",
				"request_nonce":      n,
				"signing_algo":       "ed25519",
				"signing_address":    a.Signer.SigningAddress,
				"signing_public_key": a.SigningPublicKey,
				"intel_quote":        string(encoded),
				"event_log":          a.EventLog,
				"info":               map[string]any{"instance_id": a.InstanceID, "tcb_info": map[string]any{"app_compose": a.AppCompose}},
			}
		}
		first, serving := makeReport(a, qa), makeReport(b, qb)
		root := map[string]any{}
		for k, v := range serving {
			root[k] = v
		}
		// Reformat the nested event log only in the top-level serving report.
		var log bytes.Buffer
		if err := json.Indent(&log, b.EventLog, "", "  "); err != nil {
			t.Error(err)
		}
		root["event_log"] = json.RawMessage(log.Bytes())
		root["all_attestations"] = []any{first, serving}
		root["ohttp_attestation"] = OHTTPAttestation{
			Ed25519,
			b.Signer.SigningAddress,
			hex.EncodeToString(config),
			hex.EncodeToString(ed25519.Sign(priv, config)),
		}
		json.NewEncoder(w).Encode(root)
	}))
	defer server.Close()
	calls := 0
	check := func(context.Context, MeasuredDeployment) error { calls++; return nil }
	client, e := NewDirectInferenceClient(DirectInferenceOptions{
		ClientOptions:     ClientOptions{BaseURL: server.URL + "/v1"},
		E2EE:              true,
		OHTTP:             ohttp,
		ModelVerification: VerificationOptions{CPU: CPUVerifiers{Intel: fakeQuote}, DeploymentVerifier: check},
	})
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	preflight, e := client.Verify(context.Background(), "canonical/model")
	if e != nil || preflight.ServingAttestation.InstanceID != "serving" || len(preflight.Attestations) != 2 || preflight.VerifiedAt.IsZero() {
		t.Fatalf("unexpected direct preflight: %+v, %v", preflight, e)
	}
	session, e := client.getSession(context.Background(), "canonical/model")
	if e != nil {
		t.Fatal(e)
	}
	if calls != 2 || session.result.Models[0].DeploymentProvenance != "verified" || session.result.Models[1].DeploymentProvenance != "verified" {
		t.Fatal("deployment verifier must check every report")
	}
	receipt, err := client.verifyRecord(context.Background(), "chat", &responseRecord{session: session, request: request, response: response})
	if err != nil {
		t.Fatal(err)
	}
	if sharedSigner {
		if len(receipt.Attestations) != 2 || receipt.Attestations[0].InstanceID != "other" || receipt.Attestations[1].InstanceID != "serving" {
			t.Fatal("receipt must preserve every report sharing the signer")
		}
	} else if len(receipt.Attestations) != 1 || receipt.Attestations[0].InstanceID != "serving" {
		t.Fatal("receipt must only include reports matching the signer")
	}
	if len(session.result.Models) != 2 || session.selected.Signer != b.Signer || !client.options.E2EE {
		t.Fatal("wrong routing or defaults")
	}
}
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

func TestDirectClientE2EEIsOptIn(t *testing.T) {
	for _, e2ee := range []bool{false, true} {
		name := "default plaintext"
		if e2ee {
			name = "explicit E2EE"
		}
		t.Run(name, func(t *testing.T) {
			f := newFakeCloud(t)
			f.tee, f.direct, f.encrypt = true, true, e2ee
			server := httptest.NewServer(f)
			defer server.Close()
			opts := DirectInferenceOptions{
				ClientOptions:     ClientOptions{APIKey: "test", BaseURL: server.URL + "/v1"},
				ModelVerification: VerificationOptions{CPU: CPUVerifiers{Intel: fakeQuote}},
			}
			if e2ee {
				opts.E2EE = true
				opts.E2EEVersion = E2EEVersion3
			}
			client, err := NewDirectInferenceClient(opts)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			body, err := client.Chat.Completions.New(context.Background(), typedChatRequest())
			if err != nil || !strings.Contains(body.RawJSON(), "answer") {
				t.Fatalf("response=%v err=%v", body, err)
			}
			if _, err := client.VerifyResponse(context.Background(), "chat-1"); err != nil {
				t.Fatal(err)
			}
			if f.attestations.Load() != 1 {
				t.Fatal("expected model preflight")
			}
		})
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
		ModelVerification: VerificationOptions{CPU: CPUVerifiers{Intel: fakeQuote}},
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

func TestDirectRejectsEphemeralKeyMode(t *testing.T) {
	report, quote, _ := attestationFixture(t, Ed25519)
	options := VerificationOptions{CPU: CPUVerifiers{Intel: fixedQuote(quote)}}
	for _, modes := range [][2]string{{"ephemeral", ""}, {"", "ephemeral"}, {"ephemeral", "ephemeral"}} {
		report.KeyMode = modes[0]
		binding := ClientBinding{Nonce: report.Nonce, KeyMode: modes[1]}
		_, err := VerifyDirectModelAttestation(t.Context(), report, binding, options)
		requireCode(t, err, "input.invalid")
		_, err = VerifyDirectModelAttestations(t.Context(), FetchedModelAttestations{
			Attestations: []Attestation{report}, ServingAttestation: &report, ClientBinding: binding,
		}, options)
		requireCode(t, err, "input.invalid")
	}
}
