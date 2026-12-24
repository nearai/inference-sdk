package main

import (
	"context"
	"fmt"
	"log"
	"os"

	nearai "github.com/nearai/inference-sdk/go"
)

func main() {
	models := []string{"z-ai/glm-5.3-flash", "deepseek-ai/DeepSeek-V4.1-Flash-1214"}
	if model := os.Getenv("NEARAI_MODEL"); model != "" {
		models = []string{model}
	}
	failed := false
	for _, model := range models {
		if err := verifyModel(context.Background(), model); err != nil {
			log.Printf("Attestation rejected for %s: %v", model, err)
			failed = true
		}
	}
	if failed {
		os.Exit(1)
	}
}

func verifyModel(ctx context.Context, model string) error {
	options := nearai.ClientOptions{BaseURL: os.Getenv("NEARAI_BASE_URL")}
	fetched, err := nearai.FetchModelAttestations(ctx, model, options, nearai.ModelAttestationFetchOptions{})
	if err != nil {
		return err
	}
	if len(fetched.Attestations) == 0 {
		return fmt.Errorf("no attestation returned for %s", model)
	}
	for _, report := range fetched.Attestations {
		collateral, err := nearai.FetchModelCollateral(ctx, report, fetched.ClientBinding)
		if err != nil {
			return err
		}
		verified, err := nearai.VerifyModelAttestation(ctx, report, fetched.ClientBinding, nearai.ModelVerificationOptions{Collateral: collateral})
		if err != nil {
			return err
		}
		fmt.Printf("%s: CPU %T, TCB %s, GPU %s, Compose Manager verified: %t\n%+v\n",
			model, collateral.CPU, verified.TCBStatus, verified.GPUEvidence, verified.Deployment.ComposeManager != nil, verified.Deployment.RuntimeMeasurements)
	}
	return nil
}
