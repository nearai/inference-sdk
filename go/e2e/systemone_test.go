//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	nearai "github.com/nearai/inference-sdk/go"
)

func TestSystemOne(t *testing.T) {
	model := selectedModels(t, "systemone")[0]
	for _, algo := range []nearai.SigningAlgo{nearai.Ed25519, nearai.ECDSA} {
		t.Run(string(algo), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
				MaxRetries:    2,
				ClientOptions: nearai.ClientOptions{APIKey: required(t, "NEARAI_API_KEY"), BaseURL: required(t, "NEARAI_BASE_URL")},
				SigningAlgo:   algo,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			result, err := client.SystemOne(ctx, systemOneRequest(model.ID))
			if err != nil {
				t.Fatal(err)
			}
			var receipt nearai.VerifiedCompletionResult
			if err = retry(ctx, func() error { var e error; receipt, e = client.VerifyResponse(ctx, result.DecisionID); return e }); err != nil {
				t.Fatal(err)
			}
			if receipt.ID != result.DecisionID || receipt.SignatureKind != "gateway" || receipt.Signature.Signer.SigningAlgo != algo || receipt.Attestation == nil || receipt.Attestation.SPKIFingerprint == "" {
				t.Fatal("expected TLS-bound Gateway receipt")
			}
			team, ok := result.Answers["team"].(nearai.SystemOneChoiceAnswer)
			if result.Model == "" || !ok || (team.Choice != "billing" && team.Choice != "support") {
				t.Fatal("incomplete choice answer")
			}
			if _, ok := result.Answers["billing"].(nearai.SystemOneNoulAnswer); !ok {
				t.Fatal("missing billing answer")
			}
			if _, ok := result.Answers["urgency"].(nearai.SystemOneScoreAnswer); !ok {
				t.Fatal("missing urgency answer")
			}
		})
	}
}

func systemOneRequest(model string) nearai.SystemOneParams {
	return nearai.SystemOneParams{
		Model: model,
		State: map[string]string{"message": "I was charged twice for my subscription. Please help."},
		Questions: nearai.SystemOneQuestions{
			"billing": nearai.SystemOneNoulQuestion{Instructions: "Is this about billing?"},
			"team": nearai.SystemOneChoiceQuestion{
				Instructions: "Which team should handle this?",
				Criteria: map[string]nearai.SystemOneContent{
					"billing": "Payments and subscriptions", "support": "Technical issues",
				},
			},
			"urgency": nearai.SystemOneScoreQuestion{
				Instructions: "How urgent is this request?",
				Criteria:     []nearai.SystemOneContent{"Routine", "Needs prompt attention", "Critical"},
			},
		},
	}
}

func TestStandaloneSystemOne(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 180*time.Second)
	defer cancel()
	base, key := required(t, "NEARAI_BASE_URL"), required(t, "NEARAI_API_KEY")
	client, err := nearai.NewAttestationClient(nearai.ClientOptions{APIKey: key, BaseURL: base})
	if err != nil {
		t.Fatal(err)
	}
	fetched, err := client.FetchGatewayAttestation(ctx, nearai.FetchOptions{SigningAlgo: nearai.Ed25519})
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := nearai.VerifyGatewayAttestation(ctx, fetched.Attestation, fetched.ClientBinding, nearai.VerificationOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if gateway.SPKIFingerprint == "" {
		t.Fatal("missing attested TLS binding")
	}
	transport, err := nearai.NewPinnedTransport(nil, gateway.SPKIFingerprint)
	if err != nil {
		t.Fatal(err)
	}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	client, err = nearai.NewAttestationClient(nearai.ClientOptions{APIKey: key, BaseURL: base, HTTPClient: httpClient})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(systemOneRequest(selectedModels(t, "systemone")[0].ID))
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(base, "/")+"/systemone", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set(nearai.NoAliasingHeader, "true")
	res, err := httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	id := res.Header.Get("X-Generation-Id")
	if id == "" {
		res.Body.Close()
		t.Fatal("missing decision ID")
	}
	raw := readResponse(t, res)
	var signature nearai.CompletionSignature
	if err = retry(ctx, func() error {
		var e error
		signature, e = client.FetchCompletionSignature(ctx, id, nearai.Ed25519)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if signature.Kind != "gateway" {
		t.Fatal("expected Gateway receipt")
	}
	if err = nearai.VerifyGatewayResponse(body, raw, signature, gateway); err != nil {
		t.Fatal(err)
	}
	if nearai.VerifyGatewayResponse(append(bytes.Clone(body), ' '), raw, signature, gateway) == nil {
		t.Fatal("changed request accepted")
	}
	if nearai.VerifyGatewayResponse(body, append(bytes.Clone(raw), ' '), signature, gateway) == nil {
		t.Fatal("changed response accepted")
	}
}
