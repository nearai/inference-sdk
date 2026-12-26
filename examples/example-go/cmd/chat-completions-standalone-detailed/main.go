package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"time"

	"example.com/nearai-inference-example/internal/utils"
	nearai "github.com/nearai/inference-sdk/go"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	if err := run(ctx); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	apiKey, err := utils.APIKey()
	if err != nil {
		return err
	}
	model := utils.ModelOr("deepseek-ai/DeepSeek-V4.1-Flash-1017")
	cloud := nearai.ClientOptions{BaseURL: utils.BaseURL()}
	const signingAlgo = nearai.Ed25519

	// 1. Verify the deployment

	// 1.1 Verify the Gateway and pin its TLS key.
	fetchedGateway, err := nearai.FetchGatewayAttestation(ctx, cloud, nearai.GatewayAttestationFetchOptions{
		SigningAlgo: signingAlgo,
	})
	if err != nil {
		return err
	}
	gatewayCollateral, err := nearai.FetchGatewayCollateral(ctx, fetchedGateway.Attestation, fetchedGateway.ClientBinding)
	if err != nil {
		return err
	}

	// Check the report locally against the nonce we sent and the TLS key we saw.
	gateway, err := nearai.VerifyGatewayAttestation(ctx, fetchedGateway.Attestation, fetchedGateway.ClientBinding,
		nearai.GatewayVerificationOptions{Collateral: gatewayCollateral})
	if err != nil {
		return err
	}

	if gateway.Signer.SigningAlgo != signingAlgo {
		return fmt.Errorf("unexpected Gateway signing algorithm")
	}
	if gateway.SPKIFingerprint == "" {
		return fmt.Errorf("missing verified Gateway TLS pin")
	}

	// Use the attested TLS key for every subsequent Gateway request.
	pinned, err := nearai.NewPinnedTransport(nil, gateway.SPKIFingerprint)
	if err != nil {
		return err
	}
	defer pinned.CloseIdleConnections()
	gatewayConnection := nearai.ClientOptions{
		BaseURL:    cloud.BaseURL,
		HTTPClient: &http.Client{Transport: pinned},
	}

	// 1.2 Verify each model replica.
	fetchedModels, err := nearai.FetchModelAttestations(ctx, model, gatewayConnection, nearai.ModelAttestationFetchOptions{
		SigningAlgo: signingAlgo,
	})
	if err != nil {
		return err
	}

	// The reports share a nonce. Fetch collateral for each replica's hardware.
	models := make([]nearai.VerifiedAttestation, 0, len(fetchedModels.Attestations))
	for _, attestation := range fetchedModels.Attestations {
		collateral, err := nearai.FetchModelCollateral(ctx, attestation, fetchedModels.ClientBinding)
		if err != nil {
			return err
		}

		// Supplying collateral keeps this check local, including any GPU evidence.
		verified, err := nearai.VerifyModelAttestation(ctx, attestation, fetchedModels.ClientBinding,
			nearai.ModelVerificationOptions{Collateral: collateral})
		if err != nil {
			return err
		}
		models = append(models, verified)
	}

	// 1.3 Check the Gateway and model reports against Golden Measurements.
	catalog, err := nearai.FetchGoldenMeasurementsCatalog(ctx, gateway, models)
	if err != nil {
		return err
	}

	// The catalog includes the Compose files needed for this local check.
	goldenMeasurements, err := nearai.VerifyGoldenMeasurements(ctx, gateway, models, catalog)
	if err != nil {
		return err
	}

	fmt.Printf("Verified the Gateway and %d model reports against Golden catalog %s.\n",
		len(models), goldenMeasurements.Digest)

	// 1.4 Select a verified model key for routing and encryption.
	var publicKey string
	for _, report := range models {
		if report.Signer.SigningAlgo == signingAlgo && report.SigningPublicKey != "" {
			publicKey = report.SigningPublicKey
			break
		}
	}
	if publicKey == "" {
		return fmt.Errorf("no verified Ed25519 model key")
	}

	// Pin the request to one verified replica. The SDK derives the encryption
	// key from that replica's Ed25519 signing key.
	modelKey := nearai.ModelKey{SigningAlgo: signingAlgo, PublicKey: publicKey, KeyMode: "standard"}

	// 2. Send an encrypted Chat request

	// 2.1 Use the pinned connection and a fresh receipt for this request.
	connection := gatewayConnection
	connection.APIKey = apiKey
	receipt := nearai.NewResponseReceipt()

	// 2.2 Encrypt the prompt for the selected replica. The receipt records
	// the response ID and the exact encrypted request and response bytes.
	completion, err := nearai.NewChatCompletion(ctx, utils.ChatParams(model), nearai.ChatCompletionOptions{
		ClientOptions: connection,
		ModelKey:      &modelKey,
		E2EE:          true,
		Receipt:       receipt,
	})
	if err != nil {
		return err
	}

	// 3. Verify the response signature

	// 3.1 Fetch the signature by the response ID stored in the receipt.
	id, err := receipt.ID()
	if err != nil {
		return err
	}
	signature, err := nearai.FetchCompletionSignature(ctx, id, connection, signingAlgo)
	if err != nil {
		return err
	}

	// 3.2 Verify the recorded bytes locally with the signer's attested key.
	verified, err := nearai.VerifyResponse(ctx, receipt, nearai.VerifyResponseOptions{
		Signature: &signature,
		Gateway:   &gateway,
		Models:    models,
	})
	if err != nil {
		return err
	}

	fmt.Printf("Verified %s response.\n", verified.SignatureKind)
	if len(completion.Choices) > 0 {
		fmt.Print(completion.Choices[0].Message.Content)
	}
	fmt.Println()
	return nil
}
