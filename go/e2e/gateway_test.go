//go:build e2e

// Live tests opt in with -tags=e2e and never substitute quote/GPU verifiers.
package e2e

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	nearai "github.com/nearai/inference-sdk/go"
	openai "github.com/openai/openai-go/v3"
)

type liveModel struct {
	ID, Provider, Endpoint string
	AMD, Ephemeral, PQ     bool
}

func sameSigner(left, right nearai.SigningIdentity) bool {
	return left.SigningAlgo == right.SigningAlgo &&
		strings.TrimPrefix(strings.ToLower(left.SigningAddress), "0x") == strings.TrimPrefix(strings.ToLower(right.SigningAddress), "0x")
}

func required(t *testing.T, name string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		t.Fatalf("%s is required for live E2E tests", name)
	}
	return value
}
func selectedModels(t *testing.T, endpoint string) []liveModel {
	t.Helper()
	var all []liveModel
	if err := json.Unmarshal([]byte(required(t, "NEARAI_E2E_MODELS")), &all); err != nil {
		t.Fatal(err)
	}
	selected := make([]liveModel, 0, len(all))
	for _, m := range all {
		if m.Endpoint == endpoint {
			selected = append(selected, m)
		}
	}
	if len(selected) == 0 {
		t.Fatalf("expected representative %s models", endpoint)
	}
	for _, m := range selected {
		if m.ID == "" || (m.Provider != "near" && m.Provider != "chutes" && m.Provider != "tinfoil" && m.Provider != "external") {
			t.Fatalf("invalid selected model: %v", m)
		}
	}
	return selected
}

func (mode chatMode) selectModels(t *testing.T, all []liveModel) []liveModel {
	t.Helper()
	if !mode.E2EE && !mode.OHTTP && !mode.isPQ() {
		return all
	}
	var selected []liveModel
	for _, m := range all {
		if m.Provider == "near" && (!mode.isPQ() || m.PQ) && (mode.ModelKeyMode == "" || m.Ephemeral) {
			selected = append(selected, m)
		}
	}
	if len(selected) == 0 && (mode.isPQ() || mode.ModelKeyMode == "") {
		t.Fatalf("expected a NEAR model for %s", mode.ID)
	}
	return selected
}

func TestSelectedModels(t *testing.T) {
	t.Setenv("NEARAI_E2E_MODELS", `[
		{"id":"near/amd","provider":"near","endpoint":"chat","amd":true},
		{"id":"near/process","provider":"near","endpoint":"chat","ephemeral":true,"pq":true},
		{"id":"external/chat","provider":"external","endpoint":"chat"},
		{"id":"near/embedding","provider":"near","endpoint":"embeddings"},
		{"id":"typesafe/decision","provider":"external","endpoint":"systemone"},
		{"id":"anthropic/text","provider":"external","endpoint":"messages"}
	]`)
	for endpoint, id := range map[string]string{"systemone": "typesafe/decision", "messages": "anthropic/text", "embeddings": "near/embedding"} {
		selected := selectedModels(t, endpoint)
		if len(selected) != 1 || selected[0].ID != id {
			t.Fatalf("%s selected wrong models: %v", endpoint, selected)
		}
	}
	chat := selectedModels(t, "chat")
	encrypted := chatMode{E2EE: true}.selectModels(t, chat)
	ephemeral := chatMode{E2EE: true, ModelKeyMode: "ephemeral"}.selectModels(t, chat)
	if len(chat) != 3 || len(encrypted) != 2 || !encrypted[0].AMD {
		t.Fatalf("unexpected Chat selection: all=%v encrypted=%v", chat, encrypted)
	}
	pq := chatMode{receiptMode: receiptMode{Algo: nearai.MLDSA65}}.selectModels(t, chat)
	if len(pq) != 1 || pq[0].ID != "near/process" {
		t.Fatalf("unexpected PQ selection: %v", pq)
	}
	if len(ephemeral) != 1 || ephemeral[0].ID != "near/process" {
		t.Fatalf("unexpected ephemeral selection: %v", ephemeral)
	}
}

func chatCompletionID(t *testing.T, ctx context.Context, client *nearai.InferenceClient, model string, streaming bool) string {
	t.Helper()
	request := nearai.ChatCompletionsNewParams{
		Model:               model,
		MaxCompletionTokens: openai.Int(1024),
		Messages:            []openai.ChatCompletionMessageParamUnion{openai.UserMessage("Reply with the single word OK.")},
	}
	if !streaming {
		completion, err := client.Chat.Completions.New(ctx, request)
		if err != nil {
			t.Fatal(err)
		}
		if completion.ID == "" || len(completion.Choices) == 0 || strings.TrimSpace(completion.Choices[0].Message.Content) == "" || completion.Choices[0].FinishReason != "stop" {
			t.Fatal("expected nonempty complete JSON answer")
		}
		return completion.ID
	}
	stream := client.Chat.Completions.NewStreaming(ctx, request)
	defer stream.Close()
	var id, content, finish string
	for stream.Next() {
		chunk := stream.Current()
		if strings.TrimSpace(chunk.ID) != "" {
			if id != "" && id != chunk.ID {
				t.Fatal("conflicting completion ID")
			}
			id = chunk.ID
		}
		if len(chunk.Choices) > 0 {
			choice := chunk.Choices[0]
			content += choice.Delta.Content
			if choice.FinishReason != "" {
				finish = string(choice.FinishReason)
			}
		}
	}
	if err := stream.Err(); err != nil {
		t.Fatal(err)
	}
	if id == "" || strings.TrimSpace(content) == "" || finish != "stop" {
		t.Fatal("expected nonempty complete SSE answer")
	}
	return id
}

// Poll only for a pending provider signature. The SDK retries HTTP failures.
func retryReceipt(ctx context.Context, check func() error) error {
	for _, delay := range []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second, 0} {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := check()
		if err == nil {
			return nil
		}
		var sdk *nearai.Error
		if !errors.As(err, &sdk) || sdk.Code != "api.completion_signature_unavailable" || delay == 0 {
			return err
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return nil
}

func TestReceiptRetry(t *testing.T) {
	unavailable := &nearai.Error{Code: "api.completion_signature_unavailable"}
	missing := &nearai.Error{Code: "api.http_status", Details: map[string]any{"resource": "completion_signature", "status": 404}, Retryable: true}
	invalid := &nearai.Error{Code: "signature.payload_mismatch"}
	for _, tc := range []struct {
		name            string
		failure         *nearai.Error
		failures, calls int
		wantCode        string
	}{
		{"recovers", unavailable, 2, 3, ""},
		{"unavailable", unavailable, 5, 5, unavailable.Code},
		{"signature_404", missing, 1, 1, missing.Code},
		{"invalid_signature", invalid, 1, 1, invalid.Code},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				calls := 0
				err := retryReceipt(t.Context(), func() error {
					calls++
					if calls <= tc.failures {
						return tc.failure
					}
					return nil
				})
				if calls != tc.calls {
					t.Fatalf("got %d lookups, want %d", calls, tc.calls)
				}
				if tc.wantCode == "" {
					if err != nil {
						t.Fatal(err)
					}
					return
				}
				var sdk *nearai.Error
				if !errors.As(err, &sdk) || sdk.Code != tc.wantCode || sdk.Details["status"] != tc.failure.Details["status"] {
					t.Fatalf("expected %s, got %v", tc.wantCode, err)
				}
			})
		})
	}
}

func assertEvidence(t *testing.T, m liveModel, mode chatMode, reports []nearai.VerifiedAttestation) {
	t.Helper()
	if !mode.expectsModel(m) {
		if len(reports) != 0 {
			t.Fatal("expected Gateway-only verification")
		}
		return
	}
	if len(reports) == 0 {
		t.Fatal("expected NEAR model evidence")
	}
	if mode.isPQ() && len(reports) != 1 {
		t.Fatal("expected evidence for the selected post-quantum model key")
	}
	for _, a := range reports {
		if a.GPUEvidence != "verified" {
			t.Fatal("expected verified GPU evidence")
		}
		if m.AMD {
			measurement, err := hex.DecodeString(a.Deployment.RuntimeMeasurements.SNPLaunchMeasurement)
			if err != nil || len(measurement) != 48 {
				t.Fatal("expected a verified 48-byte AMD SEV-SNP launch measurement")
			}
		}
		if mode.isPQ() && (a.Report.EncryptionPublicKey == "" || a.ModelKeyID == "") {
			t.Fatal("missing attested X-Wing key or model key ID")
		}
		if mode.usesEphemeralKey() {
			if a.Report.KeyMode != "ephemeral" || a.Report.ModelName != m.ID ||
				a.Signer.SigningAlgo != mode.Algo || a.SigningPublicKey == "" {
				t.Fatal("expected a verified ephemeral key for the requested model and algorithm")
			}
		}
	}
}

func assertModelReceipt(t *testing.T, mode chatMode, reports []nearai.VerifiedAttestation, receipt nearai.VerifiedCompletionResult) {
	t.Helper()
	signer := receipt.Signature.Signer
	// Ephemeral replicas can sign independently. Shared keys use the first eligible report.
	if mode.ModelKeyMode == "" {
		first := slices.IndexFunc(reports, func(a nearai.VerifiedAttestation) bool {
			return a.Signer.SigningAlgo == mode.Algo && a.SigningPublicKey != ""
		})
		if first < 0 || !sameSigner(signer, reports[first].Signer) {
			t.Fatal("receipt did not use the selected model key")
		}
	}
	var expected []nearai.VerifiedAttestation
	for _, report := range reports {
		if sameSigner(report.Signer, signer) {
			expected = append(expected, report)
		}
	}
	if len(expected) == 0 || !reflect.DeepEqual(receipt.Attestations, expected) {
		t.Fatal("receipt did not retain the verified signer group")
	}
}

type receiptMode struct {
	ID    string
	Algo  nearai.SigningAlgo `json:"signing_algo"`
	OHTTP bool
}
type chatMode struct {
	receiptMode
	E2EE         bool
	Version      nearai.E2EEVersion
	ModelKeyMode string `json:"model_key_mode"`
	VerifyFirst  bool   `json:"verify_first"`
}

func (m chatMode) isPQ() bool {
	return m.Algo == nearai.MLDSA65 || m.Algo == nearai.MLDSA87
}

func (m chatMode) usesEphemeralKey() bool {
	return m.ModelKeyMode == "ephemeral" || (m.isPQ() && m.E2EE)
}

func (m chatMode) expectsModel(model liveModel) bool {
	return model.Provider == "near" && (!m.isPQ() || m.E2EE)
}

type embeddingMode struct {
	ID            string
	Algo          nearai.SigningAlgo `json:"signing_algo"`
	E2EE          bool
	SignatureKind string `json:"signature_kind"`
}

type liveCases struct {
	GoldenMeasurements struct {
		BaseURL string `json:"base_url"`
		Model   string `json:"model"`
	} `json:"golden_measurements"`
	Chat       []chatMode
	Receipts   []receiptMode
	Embeddings []embeddingMode
	PQMessages []receiptMode `json:"pq_messages"`
	SystemOne  []nearai.SigningAlgo
}

func readCases(t *testing.T) liveCases {
	t.Helper()
	// The standalone binary runs from the repository root. Go test runs from go/e2e.
	data, err := os.ReadFile("e2e/live-cases.json")
	if errors.Is(err, os.ErrNotExist) {
		data, err = os.ReadFile("../../e2e/live-cases.json")
	}
	if err != nil {
		t.Fatal(err)
	}
	var cases liveCases
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	return cases
}
func TestChat(t *testing.T) {
	models := selectedModels(t, "chat")
	for _, c := range readCases(t).Chat {
		selected := c.selectModels(t, models)
		if len(selected) > 0 {
			t.Run(c.ID, func(t *testing.T) { integrated(t, c, selected) })
		}
	}
}

func integrated(t *testing.T, mode chatMode, models []liveModel) {
	e2ee, algo, ohttp, version := mode.E2EE, mode.Algo, mode.OHTTP, mode.Version
	base, key := required(t, "NEARAI_BASE_URL"), required(t, "NEARAI_API_KEY")
	for index, m := range models {
		t.Run(m.ID, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
			defer cancel()
			client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
				MaxRetries:    2,
				ClientOptions: nearai.ClientOptions{APIKey: key, BaseURL: base},
				SigningAlgo:   algo,
				E2EE:          e2ee,
				E2EEVersion:   version,
				ModelKeyMode:  mode.ModelKeyMode,
				OHTTP:         ohttp,
				ModelVerification: nearai.ModelVerificationOptions{
					Policy: nearai.ModelVerificationPolicy{RequireGPUEvidence: mode.expectsModel(m)},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			var verified nearai.AttestationVerificationResult
			if mode.VerifyFirst {
				verified, err = client.VerifyDeployment(ctx, m.ID)
				if err != nil {
					t.Fatal(err)
				}
			}
			for _, stream := range []bool{false, true} {
				if stream && m.Provider == "chutes" {
					continue
				}
				id := chatCompletionID(t, ctx, client, m.ID, stream)
				var receipt nearai.VerifiedCompletionResult
				check := func() error { var e error; receipt, e = client.VerifyResponse(ctx, id); return e }
				if mode.isPQ() && e2ee {
					err = check()
				} else {
					err = retryReceipt(ctx, check)
				}
				if err != nil {
					t.Fatal(err)
				}
				if !stream || mode.usesEphemeralKey() {
					if !mode.VerifyFirst || mode.usesEphemeralKey() {
						verified, err = client.VerifyDeployment(ctx, m.ID)
						if err != nil {
							t.Fatal(err)
						}
					}
					if verified.Gateway == nil || verified.Gateway.SPKIFingerprint == "" {
						t.Fatal("missing attested Gateway TLS binding")
					}
					if mode.isPQ() && (verified.Gateway.Signer.SigningAlgo != algo || verified.Gateway.SigningPublicKey == "") {
						t.Fatal("expected an attested Gateway key for the requested ML-DSA algorithm")
					}
					assertEvidence(t, m, mode, verified.Models)
					again, err := client.VerifyDeployment(ctx, m.ID)
					if err != nil || !again.VerifiedAt.Equal(verified.VerifiedAt) || !reflect.DeepEqual(again.Models, verified.Models) || !reflect.DeepEqual(again.Gateway, verified.Gateway) {
						t.Fatalf("cached attestation changed: %v", err)
					}
				}
				cached, err := client.VerifyResponse(ctx, id)
				if err != nil || !reflect.DeepEqual(cached, receipt) {
					t.Fatalf("cached receipt changed: %v", err)
				}
				if receipt.ID != id || receipt.Signature.Signer.SigningAlgo != algo {
					t.Fatal("wrong receipt ID or algorithm")
				}
				if mode.expectsModel(m) && (version == 0 || version == nearai.E2EEVersion4 || (index == 0 && e2ee && algo == nearai.Ed25519 && !ohttp)) && receipt.SignatureKind != "provider_tee" {
					t.Fatal("expected model-signed receipt")
				}
				if !mode.expectsModel(m) && receipt.SignatureKind != "gateway" {
					t.Fatal("expected Gateway receipt")
				}
				if receipt.SignatureKind == "provider_tee" {
					assertModelReceipt(t, mode, verified.Models, receipt)
				} else if len(receipt.Attestations) != 0 || !reflect.DeepEqual(receipt.Attestation, verified.Gateway) {
					t.Fatal("Gateway receipt did not match verified Gateway evidence")
				}
				t.Logf("%s e2ee=%t version=%d ohttp=%t stream=%t: verified %s receipt", algo, e2ee, version, ohttp, stream, receipt.SignatureKind)
			}
		})
	}
}
