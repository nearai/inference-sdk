package main

import (
	"context"
	"flag"
	"fmt"
	"log"

	"example.com/nearai-inference-example/internal/utils"
	nearai "github.com/nearai/inference-sdk/go"
)

func main() {
	chat := flag.Bool("chat", false, "send a Chat request and verify the response offline")
	flag.Parse()
	if err := run(context.Background(), *chat); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, chat bool) error {
	var apiKey string
	if chat {
		var err error
		apiKey, err = utils.APIKey()
		if err != nil {
			return err
		}
	}
	model := utils.ModelOr("deepseek-ai/DeepSeek-V4.1-Flash-1017")
	options := nearai.ClientOptions{BaseURL: utils.BaseURL()}

	materials, err := fetchAttestationMaterials(ctx, model, options)
	if err != nil {
		return err
	}
	gateway, models, err := verifyAttestationsOffline(ctx, materials)
	if err != nil {
		return err
	}

	// The verified reports determine which Compose files to download.
	catalog, err := nearai.FetchGoldenMeasurementsCatalog(ctx, gateway, models)
	if err != nil {
		return err
	}
	result, err := nearai.VerifyGoldenMeasurements(ctx, gateway, models, catalog)
	if err != nil {
		return err
	}
	fmt.Printf("%+v\n", result)
	if !chat {
		return nil
	}

	options.APIKey = apiKey
	receipt, signature, err := fetchResponseMaterials(ctx, model, options, gateway.Signer.SigningAlgo)
	if err != nil {
		return err
	}
	verified, err := nearai.VerifyResponse(ctx, receipt, nearai.VerifyResponseOptions{
		Signature: signature,
		Gateway:   &gateway,
		Models:    models,
	})
	if err != nil {
		return err
	}
	fmt.Printf("Verified %s response offline.\n", verified.SignatureKind)
	return nil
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

func fetchResponseMaterials(
	ctx context.Context, model string, options nearai.ClientOptions, algo nearai.SigningAlgo,
) (*nearai.ResponseReceipt, *nearai.CompletionSignature, error) {
	receipt := nearai.NewResponseReceipt()
	_, err := nearai.NewChatCompletion(ctx, utils.ChatParams(model), nearai.ChatCompletionOptions{
		ClientOptions: options,
		Receipt:       receipt,
	})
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
