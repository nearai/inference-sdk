package main

import (
	"context"
	"log"

	"example.com/nearai-inference-example/internal/utils"
	nearai "github.com/nearai/inference-sdk/go"
)

func main() {
	if err := run(context.Background()); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	model := utils.ModelOr("deepseek-ai/DeepSeek-V4.1-Flash-1017")

	// Both clients and standalone deployment checks share the same verifier caches.
	cpu := nearai.CPUVerifiers{
		Intel: nearai.CreateDefaultIntelCPUVerifier(),
		AMD:   nearai.CreateDefaultAMDCPUVerifier(),
	}
	gpu := nearai.GPUVerifiers{NVIDIA: nearai.CreateDefaultNVIDIAGPUVerifier()}
	goldenMeasurements, err := nearai.CreateDefaultGoldenMeasurementsVerifier()
	if err != nil {
		return err
	}

	options := nearai.InferenceOptions{
		ClientOptions:       nearai.ClientOptions{BaseURL: utils.BaseURL()},
		GatewayVerification: nearai.GatewayVerificationOptions{CPU: cpu},
		ModelVerification:   nearai.ModelVerificationOptions{CPU: cpu, GPU: gpu},
		GoldenMeasurements:  goldenMeasurements,
	}

	clientA, err := nearai.NewInferenceClient(options)
	if err != nil {
		return err
	}
	defer clientA.Close()
	clientB, err := nearai.NewInferenceClient(options)
	if err != nil {
		return err
	}
	defer clientB.Close()

	if _, err := clientA.VerifyDeployment(ctx, model); err != nil {
		return err
	}
	if _, err := clientB.VerifyDeployment(ctx, model); err != nil {
		return err
	}

	deploymentOptions := nearai.VerifyDeploymentOptions{
		ClientOptions:       options.ClientOptions,
		GatewayVerification: options.GatewayVerification,
		ModelVerification:   options.ModelVerification,
		GoldenMeasurements:  goldenMeasurements,
	}
	for range 2 {
		if _, err := nearai.VerifyDeployment(ctx, model, deploymentOptions); err != nil {
			return err
		}
	}
	return nil
}
