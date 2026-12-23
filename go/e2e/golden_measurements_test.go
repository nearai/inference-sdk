//go:build e2e

package e2e

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	nearai "github.com/nearai/inference-sdk/go"
)

func TestGoldenMeasurements(t *testing.T) {
	baseURL := strings.TrimRight(required(t, "NEARAI_BASE_URL"), "/")
	goldenCase := readCases(t).GoldenMeasurements
	if baseURL != goldenCase.BaseURL {
		t.Skip("The default Golden Measurements catalog covers production")
	}
	verifier, err := nearai.CreateDefaultGoldenMeasurementsVerifier()
	if err != nil {
		t.Fatal(err)
	}
	client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
		ClientOptions:      nearai.ClientOptions{BaseURL: baseURL},
		GoldenMeasurements: verifier,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 180*time.Second)
	defer cancel()
	result, err := client.VerifyDeployment(ctx, goldenCase.Model)
	if err != nil {
		t.Fatal(err)
	}
	golden := result.GoldenMeasurements
	if golden == nil || golden.SchemaVersion != 1 || golden.Gateway.Boot != "verified" {
		t.Fatalf("unexpected Golden Measurements result: %+v", golden)
	}
	if digest, err := hex.DecodeString(golden.Digest); err != nil || len(digest) != 32 {
		t.Fatalf("unexpected catalog digest: %q", golden.Digest)
	}
	if len(result.Models) == 0 || len(golden.Models) != len(result.Models) {
		t.Fatalf("got %d Golden reports for %d attestations", len(golden.Models), len(result.Models))
	}
	for _, report := range golden.Models {
		if report.Boot != "verified" {
			t.Fatalf("unexpected model report: %+v", report)
		}
	}
}
