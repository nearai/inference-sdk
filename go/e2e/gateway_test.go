//go:build e2e

// Live tests opt in with -tags=e2e and never substitute quote/GPU verifiers.
package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	nearai "github.com/nearai/inference-sdk/go"
	openai "github.com/openai/openai-go/v3"
)

type liveModel struct {
	ID, Provider, Endpoint string
	Ephemeral, PQ, AMD     bool
}

func (m liveModel) testName() string {
	if m.AMD {
		return "amd/" + m.ID
	}
	return m.ID
}

func (m liveModel) modelVerification(kdsURL string) nearai.VerificationOptions {
	var options nearai.VerificationOptions
	if m.AMD {
		options.CPU.AMD = nearai.CreateDefaultAMDCPUVerifier(kdsURL)
	}
	return options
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
	return selected
}

func models(t *testing.T, mode chatMode) []liveModel {
	t.Helper()
	all := selectedModels(t, "chat")

	if mode.E2EE || mode.OHTTP || mode.isPQ() {
		var selected []liveModel
		for _, m := range all {
			if m.Provider != "near" || (mode.isPQ() && !m.PQ) ||
				(mode.ModelKeyMode != "" && !m.Ephemeral) {
				continue
			}
			selected = append(selected, m)
		}
		if len(selected) == 0 {
			t.Fatalf("expected a NEAR model for %s", mode.ID)
		}
		return selected
	}
	return all
}

func TestSelectedModels(t *testing.T) {
	t.Setenv("NEARAI_E2E_MODELS", `[
		{"id":"near/chat","provider":"near","endpoint":"chat"},
		{"id":"typesafe/decision","provider":"external","endpoint":"systemone"},
		{"id":"anthropic/text","provider":"external","endpoint":"messages"}
	]`)
	for endpoint, id := range map[string]string{"chat": "near/chat", "systemone": "typesafe/decision", "messages": "anthropic/text"} {
		selected := selectedModels(t, endpoint)
		if len(selected) != 1 || selected[0].ID != id {
			t.Fatalf("%s selected wrong models: %v", endpoint, selected)
		}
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
		if chunk.ID == "" || (id != "" && id != chunk.ID) {
			t.Fatal("missing or conflicting completion ID")
		}
		id = chunk.ID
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

func retry(ctx context.Context, check func() error) error {
	for _, delay := range []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second, 0} {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := check()
		if err == nil {
			return nil
		}
		var sdk *nearai.Error
		if !errors.As(err, &sdk) || !strings.HasPrefix(sdk.Code, "api.") || (!sdk.Retryable && sdk.Code != "api.completion_signature_unavailable") || delay == 0 {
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
		failure         error
		failures, calls int
		want            error
		delay           time.Duration
	}{
		{"recovers", unavailable, 2, 3, nil, 1500 * time.Millisecond},
		{"unavailable", unavailable, 5, 5, unavailable, 7500 * time.Millisecond},
		{"signature_404", missing, 5, 5, missing, 7500 * time.Millisecond},
		{"invalid_signature", invalid, 1, 1, invalid, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				calls := 0
				err := retry(t.Context(), func() error {
					calls++
					if calls <= tc.failures {
						return tc.failure
					}
					return nil
				})
				if err != tc.want || calls != tc.calls || time.Since(start) != tc.delay {
					t.Fatalf("got %v after %d lookups and %v", err, calls, time.Since(start))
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
		if m.AMD && len(a.Deployment.RuntimeMeasurements.SNPLaunchMeasurement) != 96 {
			t.Fatal("expected verified AMD SEV-SNP launch measurement")
		}
		if a.GPUEvidence != "verified" {
			t.Fatal("expected verified GPU evidence")
		}
		if mode.usesEphemeralKey() {
			if a.Report.KeyMode != "ephemeral" || a.Report.ModelName != m.ID ||
				a.SigningPublicKey == "" || a.Signer.SigningAlgo != mode.Algo {
				t.Fatal("expected a verified ephemeral key for the requested model and algorithm")
			}
		}
		if mode.isPQ() && (a.Report.EncryptionPublicKey == "" || a.ModelKeyID == "") {
			t.Fatal("missing attested X-Wing key or model key ID")
		}
	}
}

type receiptMode struct {
	ID    string
	Algo  nearai.SigningAlgo `json:"signing_algo"`
	OHTTP bool
	AMD   bool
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
	AMDKDSURL  string `json:"amd_kds_url"`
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
	cases := readCases(t)
	for _, c := range cases.Chat {
		t.Run(c.ID, func(t *testing.T) { integrated(t, c, cases.AMDKDSURL) })
	}
}

func integrated(t *testing.T, mode chatMode, kdsURL string) {
	e2ee, algo, ohttp, version := mode.E2EE, mode.Algo, mode.OHTTP, mode.Version
	ephemeral := mode.usesEphemeralKey()
	base, key := required(t, "NEARAI_BASE_URL"), required(t, "NEARAI_API_KEY")
	for index, m := range models(t, mode) {
		if m.AMD && !mode.AMD {
			continue
		}
		requireModelReceipt := version == 0 || version == nearai.E2EEVersion4 ||
			(index == 0 && e2ee && algo == nearai.Ed25519 && !ohttp)

		t.Run(m.testName(), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
			defer cancel()
			client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
				MaxRetries:        2,
				ClientOptions:     nearai.ClientOptions{APIKey: key, BaseURL: base},
				SigningAlgo:       algo,
				E2EE:              e2ee,
				E2EEVersion:       version,
				ModelKeyMode:      mode.ModelKeyMode,
				OHTTP:             ohttp,
				ModelVerification: m.modelVerification(kdsURL),
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			var verified nearai.AttestationVerificationResult
			if mode.VerifyFirst {
				verified, err = client.Verify(ctx, m.ID)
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
				if err = retry(ctx, func() error { var e error; receipt, e = client.VerifyResponse(ctx, id); return e }); err != nil {
					t.Fatal(err)
				}

				// A retry can replace the cached evidence even for the same signer.
				if !stream || ephemeral {
					if ephemeral || !mode.VerifyFirst {
						verified, err = client.Verify(ctx, m.ID)
						if err != nil {
							t.Fatal(err)
						}
					}
					if verified.Gateway == nil || verified.Gateway.SPKIFingerprint == "" {
						t.Fatal("missing attested Gateway TLS binding")
					}
					if mode.isPQ() && (verified.Gateway.Signer.SigningAlgo != algo ||
						verified.Gateway.Report.SigningPublicKey == "") {
						t.Fatal("expected an attested Gateway key for the requested ML-DSA algorithm")
					}
					assertEvidence(t, m, mode, verified.Models)

					again, err := client.Verify(ctx, m.ID)
					if err != nil || !reflect.DeepEqual(again.Models, verified.Models) ||
						!reflect.DeepEqual(again.Gateway, verified.Gateway) {
						t.Fatalf("cached attestation changed: %v", err)
					}
					if !(mode.isPQ() && e2ee) && !again.VerifiedAt.Equal(verified.VerifiedAt) {
						t.Fatal("cached verification time changed")
					}
				}
				cached, err := client.VerifyResponse(ctx, id)
				if err != nil || !reflect.DeepEqual(cached, receipt) {
					t.Fatalf("cached receipt changed: %v", err)
				}
				if receipt.ID != id || receipt.Signature.Signer.SigningAlgo != algo {
					t.Fatal("wrong receipt ID or algorithm")
				}
				if !mode.expectsModel(m) {
					if receipt.SignatureKind != "gateway" || !sameSigner(receipt.Signature.Signer, verified.Gateway.Signer) {
						t.Fatal("expected a receipt signed by the attested Gateway")
					}
				} else if requireModelReceipt && receipt.SignatureKind != "provider_tee" {
					t.Fatal("expected model-signed receipt")
				}
				if receipt.SignatureKind == "provider_tee" {
					var selected *nearai.VerifiedAttestation
					for i := range verified.Models {
						report := &verified.Models[i]
						if report.Signer.SigningAlgo != algo || report.SigningPublicKey == "" {
							continue
						}
						if ephemeral && !sameSigner(receipt.Signature.Signer, report.Signer) {
							continue
						}
						selected = report
						break
					}
					if selected == nil || !sameSigner(receipt.Signature.Signer, selected.Signer) {
						t.Fatal("receipt did not use the selected model key")
					}
					var expected []nearai.VerifiedAttestation
					for _, report := range verified.Models {
						if sameSigner(report.Signer, selected.Signer) {
							expected = append(expected, report)
						}
					}
					if !reflect.DeepEqual(receipt.Attestations, expected) {
						t.Fatal("receipt did not retain the verified signer group")
					}
				} else if len(receipt.Attestations) != 0 || !reflect.DeepEqual(receipt.Attestation, verified.Gateway) {
					t.Fatal("Gateway receipt did not match verified Gateway evidence")
				}
				t.Logf("%s e2ee=%t version=%d ohttp=%t stream=%t: verified %s receipt", algo, e2ee, version, ohttp, stream, receipt.SignatureKind)
			}
		})
	}
}
