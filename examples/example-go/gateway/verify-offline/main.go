package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	nearai "github.com/nearai/inference-sdk/go"
)

func main() {
	ctx := context.Background()
	// Only prepare needs network access.
	materials, err := prepare(ctx)
	if err != nil {
		log.Fatal(err)
	}
	result, err := verify(ctx, materials)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%+v\n", result)
}

type modelInput struct {
	attestation nearai.Attestation
	collateral  nearai.ModelCollateral
}

type offlineMaterials struct {
	gateway           nearai.FetchedGatewayAttestation
	gatewayCollateral nearai.GatewayCollateral
	modelInputs       []modelInput
	modelBinding      nearai.ClientBinding
	golden            nearai.GoldenMeasurementsMaterials
}

func prepare(ctx context.Context) (*offlineMaterials, error) {
	model := os.Getenv("NEARAI_MODEL")
	if model == "" {
		model = "deepseek-ai/DeepSeek-V4.1-Flash-1017"
	}
	options := nearai.ClientOptions{BaseURL: os.Getenv("NEARAI_BASE_URL")}
	query := nearai.FetchOptions{}
	report, err := nearai.FetchGatewayAttestation(ctx, options, query)
	if err != nil {
		return nil, err
	}
	collateral, err := nearai.FetchGatewayCollateral(ctx, report.Attestation, report.ClientBinding)
	if err != nil {
		return nil, err
	}
	materials := &offlineMaterials{gateway: report, gatewayCollateral: *collateral}
	gateway, err := materials.verifyGateway(ctx)
	if err != nil {
		return nil, err
	}

	transport, err := nearai.NewPinnedTransport(nil, gateway.SPKIFingerprint)
	if err != nil {
		return nil, err
	}
	defer transport.CloseIdleConnections()
	options.HTTPClient = &http.Client{Transport: transport, Timeout: time.Minute}
	reports, err := nearai.FetchModelAttestations(ctx, model, options, query)
	if err != nil {
		return nil, err
	}
	materials.modelBinding = reports.ClientBinding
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
	models, err := materials.verifyModels(ctx)
	if err != nil {
		return nil, err
	}
	files, err := nearai.FetchGoldenMeasurementsMaterials(ctx, gateway, models)
	if err != nil {
		return nil, err
	}
	materials.golden = *files
	return materials, nil
}

func verify(ctx context.Context, materials *offlineMaterials) (*nearai.GoldenMeasurementsResult, error) {
	gateway, err := materials.verifyGateway(ctx)
	if err != nil {
		return nil, err
	}
	models, err := materials.verifyModels(ctx)
	if err != nil {
		return nil, err
	}
	files := materials.golden
	catalog, err := nearai.NewGoldenMeasurementsCatalogFromSigned(files.CatalogJSON, files.SignatureBundle, files.ComposeFiles)
	if err != nil {
		return nil, err
	}
	return nearai.VerifyGoldenMeasurements(ctx, gateway, models, catalog)
}

// Passing non-nil collateral to both verifiers disables online lookups.
func (m *offlineMaterials) verifyGateway(ctx context.Context) (nearai.VerifiedAttestation, error) {
	gateway, err := nearai.VerifyGatewayAttestation(ctx, m.gateway.Attestation, m.gateway.ClientBinding,
		nearai.GatewayVerificationOptions{Collateral: &m.gatewayCollateral})
	if err == nil && gateway.SPKIFingerprint == "" {
		return gateway, fmt.Errorf("missing Gateway TLS binding")
	}
	return gateway, err
}

func (m *offlineMaterials) verifyModels(ctx context.Context) ([]nearai.VerifiedAttestation, error) {
	if len(m.modelInputs) == 0 {
		return nil, fmt.Errorf("missing model attestation")
	}
	models := make([]nearai.VerifiedAttestation, 0, len(m.modelInputs))
	for _, input := range m.modelInputs {
		model, err := nearai.VerifyModelAttestation(ctx, input.attestation, m.modelBinding,
			nearai.ModelVerificationOptions{Collateral: &input.collateral})
		if err != nil {
			return nil, err
		}
		models = append(models, model)
	}
	return models, nil
}
