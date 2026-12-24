// Prepare a private archive online, then authenticate it without network lookups.
// Only open your own trusted archives. They supply the nonces and NVIDIA public keys.
package main

import (
	"context"
	"encoding/gob"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	nearai "github.com/nearai/inference-sdk/go"
)

// Keep each report paired with its downloaded materials. Passing a non-nil
// collateral object also prevents online fallback when a field is missing.
type modelEvidence struct {
	Report     nearai.Attestation
	Collateral nearai.ModelCollateral
}

type archive struct {
	Gateway           nearai.FetchedGatewayAttestation
	GatewayCollateral nearai.GatewayCollateral
	ModelBinding      nearai.ClientBinding
	Models            []modelEvidence
	Golden            nearai.GoldenMeasurementsMaterials
}

func main() {
	if len(os.Args) != 3 || (os.Args[1] != "prepare" && os.Args[1] != "verify") {
		log.Fatal("usage: verify-offline <prepare|verify> <archive.gob>")
	}
	registerArchiveTypes()
	if err := run(context.Background(), os.Args[1], os.Args[2]); err != nil {
		log.Fatal(err)
	}
}

func registerArchiveTypes() {
	// These are the concrete types stored behind Go interfaces in an archive.
	gob.Register(&nearai.IntelTDXCollateral{})
	gob.Register(&nearai.AMDSNPCollateral{})
	gob.Register(&nearai.NvidiaCollateral{})
	gob.Register([]string{})
}

func run(ctx context.Context, action, path string) error {
	if action == "prepare" {
		data, err := prepare(ctx)
		if err != nil {
			return err
		}
		file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		err = gob.NewEncoder(file).Encode(data)
		return errors.Join(err, file.Close())
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	var data archive
	if err := gob.NewDecoder(file).Decode(&data); err != nil {
		return err
	}
	result, err := data.verify(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("%+v\n", result)
	return nil
}

func prepare(ctx context.Context) (*archive, error) {
	model := os.Getenv("NEARAI_MODEL")
	if model == "" {
		model = "deepseek-ai/DeepSeek-V4.1-Flash-1017"
	}
	options := nearai.ClientOptions{BaseURL: os.Getenv("NEARAI_BASE_URL")}
	query := nearai.FetchOptions{}
	fetched, err := nearai.FetchGatewayAttestation(ctx, options, query)
	if err != nil {
		return nil, err
	}
	collateral, err := nearai.FetchGatewayCollateral(ctx, fetched.Attestation, fetched.ClientBinding)
	if err != nil {
		return nil, err
	}
	data := &archive{Gateway: fetched, GatewayCollateral: *collateral}
	gateway, err := data.verifyGateway(ctx)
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
	data.ModelBinding = reports.ClientBinding
	for _, report := range reports.Attestations {
		material, err := nearai.FetchModelCollateral(ctx, report, reports.ClientBinding)
		if err != nil {
			return nil, err
		}
		data.Models = append(data.Models, modelEvidence{Report: report, Collateral: *material})
	}
	models, err := data.verifyModels(ctx)
	if err != nil {
		return nil, err
	}
	golden, err := nearai.FetchGoldenMeasurementsMaterials(ctx, gateway, models)
	if err != nil {
		return nil, err
	}
	data.Golden = *golden
	return data, nil
}

func (a *archive) verifyGateway(ctx context.Context) (nearai.VerifiedAttestation, error) {
	gateway, err := nearai.VerifyGatewayAttestation(ctx, a.Gateway.Attestation, a.Gateway.ClientBinding, nearai.GatewayVerificationOptions{Collateral: &a.GatewayCollateral})
	if err == nil && gateway.SPKIFingerprint == "" {
		return gateway, fmt.Errorf("missing Gateway TLS binding")
	}
	return gateway, err
}

func (a *archive) verifyModels(ctx context.Context) ([]nearai.VerifiedAttestation, error) {
	if len(a.Models) == 0 {
		return nil, fmt.Errorf("missing model attestation")
	}
	models := make([]nearai.VerifiedAttestation, 0, len(a.Models))
	for _, item := range a.Models {
		model, err := nearai.VerifyModelAttestation(ctx, item.Report, a.ModelBinding, nearai.ModelVerificationOptions{Collateral: &item.Collateral})
		if err != nil {
			return nil, err
		}
		models = append(models, model)
	}
	return models, nil
}

func (a *archive) verify(ctx context.Context) (*nearai.GoldenMeasurementsResult, error) {
	gateway, err := a.verifyGateway(ctx)
	if err != nil {
		return nil, err
	}
	models, err := a.verifyModels(ctx)
	if err != nil {
		return nil, err
	}
	catalog, err := nearai.NewGoldenMeasurementsCatalogFromSigned(a.Golden.CatalogJSON, a.Golden.SignatureBundle, a.Golden.ComposeFiles)
	if err != nil {
		return nil, err
	}
	return nearai.VerifyGoldenMeasurements(ctx, gateway, models, catalog)
}
