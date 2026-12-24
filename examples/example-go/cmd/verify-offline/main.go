package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"

	nearai "github.com/nearai/inference-sdk/go"
	"github.com/openai/openai-go/v3"
)

func main() {
	chat := flag.Bool("chat", false, "send a Chat request and verify the response offline")
	flag.Parse()
	var apiKey string
	if *chat {
		apiKey = os.Getenv("NEARAI_API_KEY")
		if apiKey == "" {
			log.Fatal("NEARAI_API_KEY is required for Chat")
		}
	}
	model := os.Getenv("NEARAI_MODEL")
	if model == "" {
		model = "deepseek-ai/DeepSeek-V4.1-Flash-1017"
	}
	ctx := context.Background()
	options := nearai.ClientOptions{BaseURL: os.Getenv("NEARAI_BASE_URL")}

	materials, err := fetchAttestationMaterials(ctx, model, options)
	if err != nil {
		log.Fatal(err)
	}
	gateway, models, err := verifyAttestationsOffline(ctx, materials)
	if err != nil {
		log.Fatal(err)
	}

	// The verified reports determine which Compose files to download.
	files, err := nearai.FetchGoldenMeasurementsMaterials(ctx, gateway, models)
	if err != nil {
		log.Fatal(err)
	}
	result, err := verifyGoldenMeasurementsOffline(ctx, gateway, models, files)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%+v\n", result)
	if !*chat {
		return
	}

	options.APIKey = apiKey
	receipt, signature, err := fetchResponseMaterials(ctx, model, options, gateway.Signer.SigningAlgo)
	if err != nil {
		log.Fatal(err)
	}
	verified, err := nearai.VerifyResponse(ctx, receipt, nearai.VerifyResponseOptions{
		Signature: signature,
		Gateway:   &gateway,
		Models:    models,
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Verified %s response offline.\n", verified.SignatureKind)
}

type modelInput struct {
	attestation nearai.Attestation
	collateral  nearai.ModelCollateral
}

type attestationMaterials struct {
	gateway           nearai.FetchedGatewayAttestation
	gatewayCollateral nearai.GatewayCollateral
	modelInputs       []modelInput
	modelBinding      nearai.ClientBinding
}

func fetchAttestationMaterials(
	ctx context.Context, model string, options nearai.ClientOptions,
) (*attestationMaterials, error) {
	report, err := nearai.FetchGatewayAttestation(ctx, options, nearai.GatewayAttestationFetchOptions{})
	if err != nil {
		return nil, err
	}
	reports, err := nearai.FetchModelAttestations(ctx, model, options, nearai.ModelAttestationFetchOptions{})
	if err != nil {
		return nil, err
	}
	if len(reports.Attestations) == 0 {
		return nil, fmt.Errorf("no model attestation returned")
	}

	collateral, err := nearai.FetchGatewayCollateral(ctx, report.Attestation, report.ClientBinding)
	if err != nil {
		return nil, err
	}
	materials := &attestationMaterials{
		gateway:           report,
		gatewayCollateral: *collateral,
		modelBinding:      reports.ClientBinding,
	}
	for _, attestation := range reports.Attestations {
		collateral, err := nearai.FetchModelCollateral(ctx, attestation, reports.ClientBinding)
		if err != nil {
			return nil, err
		}
		materials.modelInputs = append(materials.modelInputs, modelInput{
			attestation: attestation,
			collateral:  *collateral,
		})
	}
	return materials, nil
}

// Passing non-nil collateral to both verifiers disables online lookups.
func verifyAttestationsOffline(
	ctx context.Context, m *attestationMaterials,
) (nearai.VerifiedAttestation, []nearai.VerifiedAttestation, error) {
	gateway, err := nearai.VerifyGatewayAttestation(ctx, m.gateway.Attestation, m.gateway.ClientBinding,
		nearai.GatewayVerificationOptions{Collateral: &m.gatewayCollateral})
	if err != nil {
		return nearai.VerifiedAttestation{}, nil, err
	}

	models := make([]nearai.VerifiedAttestation, 0, len(m.modelInputs))
	for _, input := range m.modelInputs {
		model, err := nearai.VerifyModelAttestation(ctx, input.attestation, m.modelBinding,
			nearai.ModelVerificationOptions{Collateral: &input.collateral})
		if err != nil {
			return nearai.VerifiedAttestation{}, nil, err
		}
		models = append(models, model)
	}
	return gateway, models, nil
}

func verifyGoldenMeasurementsOffline(
	ctx context.Context,
	gateway nearai.VerifiedAttestation,
	models []nearai.VerifiedAttestation,
	files *nearai.GoldenMeasurementsMaterials,
) (*nearai.GoldenMeasurementsResult, error) {
	catalog, err := nearai.NewGoldenMeasurementsCatalogFromSigned(files.CatalogJSON, files.SignatureBundle, files.ComposeFiles)
	if err != nil {
		return nil, err
	}
	return nearai.VerifyGoldenMeasurements(ctx, gateway, models, catalog)
}

func fetchResponseMaterials(
	ctx context.Context, model string, options nearai.ClientOptions, algo nearai.SigningAlgo,
) (*nearai.ResponseReceipt, *nearai.CompletionSignature, error) {
	receipt := nearai.NewResponseReceipt()
	_, err := nearai.NewChatCompletion(ctx, nearai.ChatCompletionsNewParams{
		Model:               model,
		Messages:            []openai.ChatCompletionMessageParamUnion{openai.UserMessage("Reply with the word ok.")},
		MaxCompletionTokens: openai.Int(1024),
	}, nearai.ChatCompletionOptions{ClientOptions: options, Receipt: receipt})
	if err != nil {
		return nil, nil, err
	}
	id, err := receipt.ID()
	if err != nil {
		return nil, nil, err
	}
	signature, err := nearai.FetchCompletionSignature(ctx, id, options, algo)
	if err != nil {
		return nil, nil, err
	}
	return receipt, &signature, nil
}
