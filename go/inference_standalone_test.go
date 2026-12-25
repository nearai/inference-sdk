package nearai

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openai/openai-go/v3"
)

func standaloneChatOptions(t *testing.T, client *InferenceClient) (ChatCompletionOptions, VerifyResponseOptions) {
	t.Helper()
	o, verify := standaloneTestOptions(t, client)
	return ChatCompletionOptions{
		ClientOptions: o.ClientOptions, ModelKey: o.ModelKey, Receipt: o.Receipt,
		E2EE: client.options.E2EE, E2EEVersion: client.options.E2EEVersion,
	}, verify
}

func TestStandaloneReceiptLifecycle(t *testing.T) {
	f := newFakeCloud(t)
	c, _ := fakeClient(t, f, nil)
	o, verify := standaloneChatOptions(t, c)
	ctx := t.Context()
	_, err := o.Receipt.ID()
	requireCode(t, err, "api.completion_not_found")
	_, err = VerifyResponse(ctx, o.Receipt, verify)
	requireCode(t, err, "api.completion_not_found")
	var result *openai.ChatCompletion
	result, err = NewChatCompletion(ctx, typedChatRequest(), o)
	if err != nil {
		t.Fatal(err)
	}
	if result.ID != "chat-1" {
		t.Fatalf("unexpected completion ID %q", result.ID)
	}
	_, err = NewChatCompletion(ctx, typedChatRequest(), o)
	requireCode(t, err, "api.invalid_input")
	f.unavailable.Store(true)
	_, err = VerifyResponse(ctx, o.Receipt, verify)
	requireCode(t, err, "api.completion_signature_unavailable")
	f.unavailable.Store(false)
	checks := make(chan error, 8)
	for range cap(checks) {
		go func() {
			v, err := VerifyResponse(ctx, o.Receipt, verify)
			if err == nil && v.ID != result.ID {
				err = errors.New("wrong receipt")
			}
			checks <- err
		}()
	}
	for range cap(checks) {
		if err := <-checks; err != nil {
			t.Fatal(err)
		}
	}
	if f.chats.Load() != 1 || f.signatureCalls.Load() != 1+int32(cap(checks)) {
		t.Fatal("expected one request and an independent lookup per verification")
	}
	_, err = c.VerifyResponse(ctx, result.ID)
	requireCode(t, err, "api.completion_not_found")
}

func TestStandaloneStreamLifecycle(t *testing.T) {
	for _, mode := range []string{"complete", "abort", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			f := newFakeCloud(t)
			f.stream = true
			c, _ := fakeClient(t, f, nil)
			o, verify := standaloneChatOptions(t, c)
			requestCtx, cancelRequest := context.WithCancel(t.Context())
			defer cancelRequest()
			stream := NewChatCompletionStreaming(requestCtx, typedChatRequest(), o)
			defer stream.Close()
			if !stream.Next() {
				t.Fatal("missing first event", stream.Err())
			}
			id, err := o.Receipt.ID()
			if err != nil || id != "chat-1" || id != stream.Current().ID {
				t.Fatalf("unexpected stream ID %q, %v", id, err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
			defer cancel()
			_, err = VerifyResponse(ctx, o.Receipt, verify)
			if !errors.Is(err, context.DeadlineExceeded) || f.signatureCalls.Load() != 0 {
				t.Fatalf("premature verification: %v", err)
			}
			if mode != "complete" {
				if mode == "abort" {
					stream.Close()
				} else {
					cancelRequest()
				}
				wait, stop := context.WithTimeout(t.Context(), time.Second)
				defer stop()
				_, err = VerifyResponse(wait, o.Receipt, verify)
				requireCode(t, err, "api.transport_failed")
				if f.signatureCalls.Load() != 0 {
					t.Fatal("verified an interrupted response")
				}
				return
			}
			for stream.Next() {
			}
			if err := stream.Err(); err != nil {
				t.Fatal(err)
			}
			checkStandaloneReceipt(t, o.Receipt, verify, id)
		})
	}
}

func TestDeploymentIsolationAndPartialEvidence(t *testing.T) {
	f := newFakeCloud(t)
	f.tee = true
	c, _ := fakeClient(t, f, nil)
	for range 2 {
		result, err := VerifyDeployment(t.Context(), "canonical/model", testDeploymentOptions(c.options))
		if err != nil || len(result.Models) != 1 || result.ModelKey == nil || result.ModelKey.PublicKey != f.a.SigningPublicKey || result.ModelKey.SigningAlgo != Ed25519 {
			t.Fatalf("deployment did not select the verified model key: %v", err)
		}
	}
	if f.modelReports.Load() != 2 || f.chats.Load() != 0 {
		t.Fatal("shared standalone sessions or sent a prompt")
	}
	o := testDeploymentOptions(c.options)
	o.ModelVerification.Policy.Deployment = func(context.Context, string, MeasuredDeployment) error { return errors.New("rejected") }
	_, err := VerifyDeployment(t.Context(), "canonical/model", o)
	requireCode(t, err, "policy.deployment_rejected")
	var sdk *Error
	if !errors.As(err, &sdk) || sdk.PartialResult == nil || sdk.PartialResult.Gateway == nil || len(sdk.PartialResult.Models) != 0 {
		t.Fatalf("expected only authenticated Gateway evidence: %v", err)
	}
}

func TestStandaloneVerifyDeploymentRequiresEphemeralEvidence(t *testing.T) {
	f := newFakeCloud(t)
	f.authorization = ""
	o := testDeploymentOptions(f.options())
	o.APIKey = ""
	o.ModelKeyMode = "unsupported"
	_, err := VerifyDeployment(t.Context(), "canonical/model", o)
	if requireCode(t, err, "api.invalid_input").Details["field"] != "ModelKeyMode" || f.attestations.Load() != 0 {
		t.Fatal("invalid key mode reached the Gateway")
	}

	o.ModelKeyMode = "ephemeral"
	_, err = VerifyDeployment(t.Context(), "canonical/model", o)
	requireCode(t, err, "policy.model_attestation_required")

	f.tee = true
	deployment, err := VerifyDeployment(t.Context(), "canonical/model", o)
	if err != nil || deployment.ModelKey == nil || deployment.ModelKey.PublicKey != f.a.SigningPublicKey ||
		len(deployment.Models) != 1 || deployment.Models[0].Report.KeyMode != "ephemeral" || f.chats.Load() != 0 {
		t.Fatalf("expected an attested process key without inference: %v", err)
	}
}

func TestStandaloneChatNeedsOnlyAPIKey(t *testing.T) {
	f := newFakeCloud(t)
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	http.DefaultTransport = cloudTestTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodPost || req.URL.String() != DefaultBaseURL+"/chat/completions" ||
			req.Header.Get("X-Model-Pub-Key") != "" || req.Header.Get("X-Encryption-Version") != "" {
			t.Fatalf("unexpected request: %s %s", req.Method, req.URL)
		}
		return f.RoundTrip(req)
	})
	o := ChatCompletionOptions{ClientOptions: ClientOptions{APIKey: "test"}}
	result, err := NewChatCompletion(t.Context(), typedChatRequest(), o)
	if err != nil || result.ID != "chat-1" {
		t.Fatalf("standalone Chat: %v", err)
	}
	f.stream = true
	consumeProviderStream(t, NewChatCompletionStreaming(t.Context(), typedChatRequest(), o))

	o.E2EE = true
	_, err = NewChatCompletion(t.Context(), typedChatRequest(), o)
	requireCode(t, err, "api.invalid_input")
	requireCode(t, NewChatCompletionStreaming(t.Context(), typedChatRequest(), o).Err(), "api.invalid_input")
	_, err = NewEmbedding(t.Context(), embeddingParams(), EmbeddingOptions{ClientOptions: o.ClientOptions, E2EE: true})
	requireCode(t, err, "api.invalid_input")
	if f.chats.Load() != 2 {
		t.Fatal("encrypted request without a key reached the network")
	}
}

func TestStandaloneVerificationUsesCallerConnectionAndEvidence(t *testing.T) {
	f := newFakeCloud(t)
	f.useECDSA()
	deploymentOpts := testDeploymentOptions(f.options())
	deploymentOpts.SigningAlgo = ECDSA
	deployment, err := VerifyDeployment(t.Context(), "canonical/model", deploymentOpts)
	if err != nil || deployment.ModelKey != nil {
		t.Fatalf("gateway-only deployment: %v", err)
	}
	o := ChatCompletionOptions{
		ClientOptions: deploymentOpts.ClientOptions, Receipt: NewResponseReceipt(),
		ModelKey: &ModelKey{SigningAlgo: ECDSA, PublicKey: f.a.SigningPublicKey},
	}
	result, err := NewChatCompletion(t.Context(), typedChatRequest(), o)
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyResponse(t.Context(), o.Receipt, VerifyResponseOptions{})
	requireCode(t, err, "api.invalid_input")

	lookups := 0
	f.authorization = "Bearer lookup"
	transport := cloudTestTransport(func(req *http.Request) (*http.Response, error) {
		lookups++
		if req.Method != http.MethodGet || req.URL.Host != "lookup.test" || req.URL.Path != "/v1/signature/"+result.ID ||
			req.URL.Query().Get("signing_algo") != "ecdsa" || req.Header.Get("X-Workspace") != "other" {
			t.Fatalf("unexpected lookup: %s %s", req.Method, req.URL)
		}
		if lookups == 1 {
			return &http.Response{StatusCode: 404, Header: http.Header{"Retry-After": {"0"}}, Body: http.NoBody}, nil
		}
		return f.RoundTrip(req)
	})
	verify := VerifyResponseOptions{
		ClientOptions: ClientOptions{APIKey: "lookup", BaseURL: "https://lookup.test/v1",
			Headers: http.Header{"X-Workspace": {"other"}}, HTTPClient: &http.Client{Transport: transport}},
		MaxRetries: 1, Gateway: deployment.Gateway,
	}
	checkStandaloneReceipt(t, o.Receipt, verify, result.ID)
	verify.Gateway.Signer.SigningAddress = strings.Repeat("11", 20)
	_, err = VerifyResponse(t.Context(), o.Receipt, verify)
	requireCode(t, err, "signature.signer_mismatch")
	if lookups != 3 || f.chats.Load() != 1 || f.attestations.Load() != 1 || f.metadata.Load() != 1 {
		t.Fatal("expected independent verification without another preflight or inference")
	}
}

func fetchStandaloneSignature(t *testing.T, receipt *ResponseReceipt, verify VerifyResponseOptions) *CompletionSignature {
	t.Helper()
	id, err := receipt.ID()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := FetchCompletionSignature(t.Context(), id, verify.ClientOptions, verify.Gateway.Signer.SigningAlgo)
	if err != nil {
		t.Fatal(err)
	}
	return &sig
}

func TestStandaloneOfflineVerification(t *testing.T) {
	f := newFakeCloud(t)
	client, _ := fakeClient(t, f, nil)
	o, verify := standaloneChatOptions(t, client)
	result, err := NewChatCompletion(t.Context(), typedChatRequest(), o)
	if err != nil {
		t.Fatal(err)
	}
	verify.Signature = fetchStandaloneSignature(t, o.Receipt, verify)
	verify.BaseURL, verify.MaxRetries = "unused", -1
	checkStandaloneReceipt(t, o.Receipt, verify, result.ID)

	// Even with a working connection, invalid evidence must fail locally.
	verify.ClientOptions, verify.MaxRetries = o.ClientOptions, 0
	wrong := verify
	wrong.Gateway = new(*verify.Gateway)
	wrong.Gateway.Signer.SigningAddress = strings.Repeat("11", 32)
	_, err = VerifyResponse(t.Context(), o.Receipt, wrong)
	requireCode(t, err, "signature.signer_mismatch")
	verify.Signature.SignedText += "changed"
	_, err = VerifyResponse(t.Context(), o.Receipt, verify)
	requireCode(t, err, "signature.payload_mismatch")
	if f.signatureCalls.Load() != 1 || f.chats.Load() != 1 {
		t.Fatal("offline verification repeated the lookup or request")
	}
}

func TestStandaloneModelReceiptUsesActualRoutingKey(t *testing.T) {
	f := newFakeCloud(t)
	f.tee, f.extraModel, f.sharedModel = true, true, true
	client, _ := fakeClient(t, f, nil)
	o, verify := standaloneChatOptions(t, client)
	var pin string
	o.HTTPClient = &http.Client{Transport: cloudTestTransport(func(req *http.Request) (*http.Response, error) {
		pin = req.Header.Get("X-Model-Pub-Key")
		return f.RoundTrip(req)
	})}
	result, err := NewChatCompletion(t.Context(), typedChatRequest(), o)
	if err != nil || pin != f.a.SigningPublicKey {
		t.Fatalf("unexpected plaintext routing key %q, %v", pin, err)
	}
	// Mutations after dispatch cannot replace the key recorded for the request.
	o.ModelKey.PublicKey = verify.Models[1].SigningPublicKey
	otherMode := verify.Models[0]
	otherMode.Report.KeyMode = "ephemeral"
	verify.Models = append(verify.Models, otherMode)
	receipt, err := VerifyResponse(t.Context(), o.Receipt, verify)
	if err != nil || len(receipt.Attestations) != 2 || receipt.ID != result.ID {
		t.Fatalf("shared signer: %v", err)
	}
	for _, field := range []string{"key", "algorithm", "mode"} {
		wrong := verify
		wrong.Signature = &receipt.Signature
		wrong.Models = cloneAttestations(verify.Models[:1])
		switch field {
		case "key":
			wrong.Models[0].SigningPublicKey = verify.Models[1].SigningPublicKey
		case "algorithm":
			wrong.Models[0].Signer.SigningAlgo = ECDSA
		case "mode":
			wrong.Models[0].Report.KeyMode = "ephemeral"
		}
		_, err := VerifyResponse(t.Context(), o.Receipt, wrong)
		requireCode(t, err, "signature.signer_mismatch")
	}

	o.ModelKey, o.Receipt = nil, NewResponseReceipt()
	result, err = NewChatCompletion(t.Context(), typedChatRequest(), o)
	if err != nil || pin != "" {
		t.Fatalf("unexpected key on an unpinned request: %q, %v", pin, err)
	}
	checkStandaloneReceipt(t, o.Receipt, verify, result.ID)
	verify.Models = verify.Models[1:2]
	_, err = VerifyResponse(t.Context(), o.Receipt, verify)
	requireCode(t, err, "api.model_attestation_signer_not_found")
	verify.Models = nil
	_, err = VerifyResponse(t.Context(), o.Receipt, verify)
	requireCode(t, err, "signature.kind_mismatch")
	if f.attestations.Load() != 2 || f.metadata.Load() != 1 {
		t.Fatal("inference or verification repeated the deployment checks")
	}
}

func TestStandaloneE2EEWithExplicitOHTTPTransport(t *testing.T) {
	f := newFakeCloud(t)
	f.tee, f.encrypt = true, true
	handler := testOHTTPHandler(t, f, f, false)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/chat/completions" {
			t.Error("bypassed the caller's OHTTP transport")
		}
		handler.ServeHTTP(w, r)
	}))
	defer server.Close()

	deploymentOpts := testDeploymentOptions(f.options())
	deploymentOpts.BaseURL, deploymentOpts.HTTPClient = server.URL+"/v1", server.Client()
	deploymentOpts.OHTTP = true
	var checks int
	deploymentOpts.GoldenMeasurements = GoldenMeasurementsVerifierFunc(func(context.Context, VerifiedAttestation, []VerifiedAttestation) (*GoldenMeasurementsResult, error) {
		checks++
		return &GoldenMeasurementsResult{}, nil
	})
	deployment, err := VerifyDeployment(t.Context(), "canonical/model", deploymentOpts)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := NewOHTTPTransport(deployment.OHTTPKeyConfig, deploymentOpts.BaseURL, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	verify := VerifyResponseOptions{ClientOptions: deploymentOpts.ClientOptions, Gateway: deployment.Gateway, Models: deployment.Models}
	o := ChatCompletionOptions{
		ClientOptions: deploymentOpts.ClientOptions, E2EE: true, E2EEVersion: E2EEVersion3,
		ModelKey: deployment.ModelKey, Receipt: NewResponseReceipt(),
	}
	o.HTTPClient = &http.Client{Transport: transport}
	result, err := NewChatCompletion(t.Context(), typedChatRequest(), o)
	if err != nil || len(result.Choices) != 1 || result.Choices[0].Message.Content != "answer" {
		t.Fatalf("decrypted response: %v", err)
	}
	checkStandaloneReceipt(t, o.Receipt, verify, result.ID)
	f.stream = true
	o.Receipt = NewResponseReceipt()
	consumeProviderStream(t, NewChatCompletionStreaming(t.Context(), typedChatRequest(), o))
	checkStandaloneReceipt(t, o.Receipt, verify, "chat-2")
	if checks != 1 || f.attestations.Load() != 2 || f.metadata.Load() != 1 || f.chats.Load() != 2 || f.signatureCalls.Load() != 2 {
		t.Fatal("expected one deployment check and two encrypted exchanges")
	}
}

func TestStandaloneRetriesKeepTheSuppliedEphemeralKey(t *testing.T) {
	publicKey := newFakeCloud(t).a.SigningPublicKey
	attempts := 0
	transport := cloudTestTransport(func(req *http.Request) (*http.Response, error) {
		attempts++
		if req.URL.Path != "/v1/chat/completions" || req.Header.Get("X-Model-Pub-Key") != publicKey ||
			req.Header.Get("X-Key-Mode") != "ephemeral" || req.Header.Get("X-Encryption-Version") != "4" {
			t.Fatalf("attempt %d expected v4 Chat with the supplied ephemeral key, got %s", attempts, req.URL)
		}
		return &http.Response{
			StatusCode: http.StatusConflict,
			Header:     http.Header{"Retry-After": {"0"}},
			Body:       io.NopCloser(strings.NewReader(`{"error":{"code":"stale_model_key"}}`)),
		}, nil
	})
	o := ChatCompletionOptions{
		ClientOptions: ClientOptions{HTTPClient: &http.Client{Transport: transport}},
		ModelKey:      &ModelKey{SigningAlgo: Ed25519, PublicKey: publicKey},
		E2EE:          true,
		ModelKeyMode:  "ephemeral",
		MaxRetries:    1,
	}
	_, err := NewChatCompletion(t.Context(), typedChatRequest(), o)
	requireInferenceHTTPStatus(t, err, http.StatusConflict)
	if attempts != 2 {
		t.Fatalf("expected two attempts with the same key, got %d", attempts)
	}
}

func TestStandaloneEphemeralStreamRequiresModelSignature(t *testing.T) {
	for _, gateway := range []bool{false, true} {
		f := newFakeCloud(t)
		f.tee, f.gatewayReceipt = true, gateway
		handler := v4StreamHandler(t, f, streamReceiptCase{Event: map[string]any{"id": "chat-1", "choices": []any{}}})
		client, _ := fakeClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/chat/completions" && (r.Header.Get("X-Key-Mode") != "ephemeral" || r.Header.Get("X-Model-Pub-Key") != f.a.SigningPublicKey) {
				t.Error("lost selected mode or routing key")
			}
			handler.ServeHTTP(w, r)
		}), func(o *InferenceOptions) {
			o.E2EE, o.E2EEVersion, o.ModelKeyMode = true, E2EEVersion4, "ephemeral"
		})
		o, verify := standaloneChatOptions(t, client)
		consumeProviderStream(t, NewChatCompletionStreaming(t.Context(), typedChatRequest(), o))
		verify.Signature = fetchStandaloneSignature(t, o.Receipt, verify)
		if gateway {
			_, err := VerifyResponse(t.Context(), o.Receipt, verify)
			requireCode(t, err, "signature.kind_mismatch")
		} else {
			checkStandaloneReceipt(t, o.Receipt, verify, "chat-1")
		}
		if f.signatureCalls.Load() != 1 {
			t.Fatal("verification fetched a second signature")
		}
	}
}

func TestSelectedKeyModeAppliesToStandaloneAndPrepare(t *testing.T) {
	f := newFakeCloud(t)
	f.tee = true
	opts := testDeploymentOptions(f.options())
	for _, mode := range []string{"", "ephemeral"} {
		opts.ModelKeyMode = mode
		deployment, err := VerifyDeployment(t.Context(), "canonical/model", opts)
		if err != nil {
			t.Fatal(err)
		}
		key := deployment.ModelKey
		req, _ := http.NewRequest(http.MethodPost, "https://example.test/v1/chat/completions", strings.NewReader(`{"model":"canonical/model","messages":[]}`))
		o := ChatCompletionOptions{ClientOptions: opts.ClientOptions, ModelKey: key}
		if mode == "" {
			o.E2EE, o.ModelKeyMode = true, "ephemeral"
			_, err := PrepareE2EEChatRequest(req, *key, "ephemeral")
			requireCode(t, err, "api.invalid_input")
		} else {
			prepared, err := PrepareE2EEChatRequest(req, *key)
			if err != nil || prepared.Request.Header.Get("X-Key-Mode") != mode {
				t.Fatalf("lost selected mode: %v", err)
			}
			_, err = PrepareE2EEChatRequestWithVersion(req, *key, E2EEVersion3)
			requireCode(t, err, "api.invalid_input")
			_, err = NewEmbedding(t.Context(), embeddingParams(), EmbeddingOptions{ClientOptions: opts.ClientOptions, ModelKey: key, E2EE: true})
			requireCode(t, err, "api.invalid_input")
		}
		_, err = NewChatCompletion(t.Context(), typedChatRequest(), o)
		requireCode(t, err, "api.invalid_input")
	}
	if f.chats.Load() != 0 {
		t.Fatal("invalid mode reached inference")
	}
}

func TestStandaloneUnpinnedClassicalAlgorithmFromEvidence(t *testing.T) {
	f := newFakeCloud(t)
	f.useECDSA()
	options := testDeploymentOptions(f.options())
	options.SigningAlgo = ECDSA
	deployment, err := VerifyDeployment(t.Context(), "canonical/model", options)
	if err != nil {
		t.Fatal(err)
	}
	o := ChatCompletionOptions{ClientOptions: options.ClientOptions, Receipt: NewResponseReceipt()}
	result, err := NewChatCompletion(t.Context(), typedChatRequest(), o)
	if err != nil {
		t.Fatal(err)
	}
	verify := VerifyResponseOptions{ClientOptions: options.ClientOptions, Gateway: deployment.Gateway}
	checkStandaloneReceipt(t, o.Receipt, verify, result.ID)
	verify.Gateway.Signer.SigningAlgo = MLDSA65
	_, err = VerifyResponse(t.Context(), o.Receipt, verify)
	requireCode(t, err, "signature.signer_mismatch")
	if f.signatureCalls.Load() != 1 {
		t.Fatal("looked up a PQ signature without opting in")
	}
}
