// Compare reusing a client's verified session with sharing verification materials.
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	nearai "github.com/nearai/inference-sdk/go"
)

func main() {
	if err := run(context.Background()); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	model := os.Getenv("NEARAI_MODEL")
	if model == "" {
		model = "deepseek-ai/DeepSeek-V4.1-Flash-1017"
	}
	cpu := nearai.CPUVerifiers{Intel: nearai.CreateDefaultIntelCPUVerifier(), AMD: nearai.CreateDefaultAMDCPUVerifier()}
	gpu := nearai.GPUVerifiers{NVIDIA: nearai.CreateDefaultNVIDIAGPUVerifier()}
	golden, err := nearai.CreateDefaultGoldenMeasurementsVerifier()
	if err != nil {
		return err
	}
	// Pass the same verifier instances to both clients and standalone checks.
	options := nearai.InferenceOptions{
		ClientOptions:       nearai.ClientOptions{BaseURL: os.Getenv("NEARAI_BASE_URL")},
		GatewayVerification: nearai.GatewayVerificationOptions{CPU: cpu},
		ModelVerification:   nearai.ModelVerificationOptions{CPU: cpu, GPU: gpu},
		GoldenMeasurements:  golden,
	}
	a, err := nearai.NewInferenceClient(options)
	if err != nil {
		return err
	}
	defer a.Close()
	b, err := nearai.NewInferenceClient(options)
	if err != nil {
		return err
	}
	defer b.Close()

	// Only the second call on A reuses a session. Every call matches Golden.
	for _, check := range []struct {
		label  string
		client *nearai.InferenceClient
	}{
		{"Client A", a}, {"Client A again", a}, {"Client B", b},
	} {
		result, err := check.client.VerifyDeployment(ctx, model)
		if err != nil {
			return err
		}
		if err := show(check.label, result); err != nil {
			return err
		}
	}
	for i := 1; i <= 2; i++ {
		result, err := nearai.VerifyDeployment(ctx, model, options)
		if err != nil {
			return err
		}
		if err := show(fmt.Sprintf("Standalone %d", i), result); err != nil {
			return err
		}
	}
	return nil
}

func show(label string, result nearai.AttestationVerificationResult) error {
	if result.GoldenMeasurements == nil {
		return fmt.Errorf("missing Golden Measurements result")
	}
	fmt.Printf("%-16s Gateway nonce %.12s  Catalog digest %.12s\n", label, result.Gateway.Report.Nonce, result.GoldenMeasurements.Digest)
	return nil
}
