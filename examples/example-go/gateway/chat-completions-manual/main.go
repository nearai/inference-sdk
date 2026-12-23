package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"example.com/nearai-inference-example/internal/demo"
	nearai "github.com/nearai/inference-sdk/go"
)

func main() {
	c, err := demo.ConfigurationForModel("deepseek-ai/DeepSeek-V4.1-Flash-1017")
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	if err = run(ctx, c); err != nil {
		log.Fatal(err)
	}
}

// This example authenticates reports before selecting an E2EE key, pins Gateway TLS,
// captures exact ciphertext below decryption, and verifies receipts after EOF.
func run(ctx context.Context, c demo.Config) error {
	opts := nearai.ClientOptions{BaseURL: c.BaseURL}
	var modelAttestations []nearai.VerifiedAttestation
	fetch := nearai.FetchOptions{SigningAlgo: c.Algo}
	report, err := nearai.FetchGatewayAttestation(ctx, opts, fetch)
	if err != nil {
		return err
	}
	gateway, err := nearai.VerifyGatewayAttestation(ctx, report.Attestation, report.ClientBinding, nearai.GatewayVerificationOptions{})
	if err != nil {
		return err
	}
	if gateway.SPKIFingerprint == "" {
		return fmt.Errorf("Gateway did not supply attested TLS binding")
	}
	fmt.Println("Gateway attestation verified.")
	pinned, err := nearai.NewPinnedTransport(nil, gateway.SPKIFingerprint)
	if err != nil {
		return err
	}
	defer pinned.CloseIdleConnections()
	opts.APIKey = c.Key
	opts.HTTPClient = &http.Client{
		Transport:     pinned,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	fetched, err := nearai.FetchModelAttestations(ctx, c.Model, opts, fetch)
	if err != nil {
		return err
	}
	if len(fetched.Attestations) == 0 {
		return fmt.Errorf("Gateway returned no model attestations")
	}
	for _, report := range fetched.Attestations {
		verified, err := nearai.VerifyModelAttestation(ctx, report, fetched.ClientBinding, nearai.ModelVerificationOptions{})
		if err != nil {
			return err
		}
		modelAttestations = append(modelAttestations, verified)
	}
	fmt.Printf("Verified %d model attestations.\n", len(modelAttestations))
	if _, err := nearai.VerifyGoldenMeasurements(ctx, gateway, modelAttestations, nil); err != nil {
		return err
	}
	fmt.Println("Golden measurements verified.")
	var selectedModelAttestation *nearai.VerifiedAttestation
	for i := range modelAttestations {
		if modelAttestations[i].Signer.SigningAlgo == c.Algo && modelAttestations[i].SigningPublicKey != "" {
			selectedModelAttestation = &modelAttestations[i]
			break
		}
	}
	if selectedModelAttestation == nil {
		return fmt.Errorf("no verified model public key")
	}
	modelKey := nearai.E2EEModelKey{SigningAlgo: c.Algo, PublicKey: selectedModelAttestation.SigningPublicKey}
	for _, stream := range []bool{false, true} {
		result, err := sendCompletion(ctx, c, opts.HTTPClient, modelKey, stream)
		if err != nil {
			return err
		}

		sig, err := nearai.FetchCompletionSignature(ctx, result.id, opts, c.Algo)
		if err != nil {
			return err
		}
		if sig.Kind == "gateway" {
			err = nearai.VerifyGatewayResponse(result.requestBody, result.responseBody, sig, gateway)
		} else {
			// Verify against the same model key selected before sending the request.
			err = nearai.VerifyModelResponse(result.requestBody, result.responseBody, sig, *selectedModelAttestation)
		}
		if err != nil {
			return err
		}
		if sig.Kind == "provider_tee" {
			matchingAttestations, err := nearai.FindModelAttestationsForSignature(modelAttestations, sig)
			if err != nil {
				return err
			}
			fmt.Printf("Verified model response signature (%d matching reports).\n", len(matchingAttestations))
		} else {
			fmt.Println("Verified Gateway response signature.")
		}
		if !stream {
			fmt.Println(result.text)
		}
	}
	return nil
}

type completion struct {
	id, text                  string
	requestBody, responseBody []byte
}

func sendCompletion(ctx context.Context, c demo.Config, client *http.Client, modelKey nearai.E2EEModelKey, stream bool) (*completion, error) {
	body, err := json.Marshal(map[string]any{
		"model":                 c.Model,
		"messages":              []map[string]string{{"role": "user", "content": "Reply with the word ok."}},
		"max_completion_tokens": 1024,
		"stream":                stream,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", c.BaseURL+"chat/completions", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	prepared, err := nearai.PrepareE2EEV4Request(req, modelKey, "/v1/chat/completions")
	if err != nil {
		return nil, err
	}

	// Record the exact encrypted bytes before sending and decrypting them.
	req = prepared.Request
	wireRequest, err := io.ReadAll(req.Body)
	req.Body.Close()
	if err != nil {
		return nil, err
	}
	req.Body = io.NopCloser(bytes.NewReader(wireRequest))
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Chat request failed (%d)", res.StatusCode)
	}

	var wire bytes.Buffer
	result := &completion{requestBody: wireRequest}
	if stream {
		decrypted := prepared.DecryptSSE(io.NopCloser(io.TeeReader(res.Body, &wire)))
		defer decrypted.Close()
		result.id, err = demo.ReadChatStream(decrypted, os.Stdout)
	} else {
		if _, err := wire.ReadFrom(res.Body); err != nil {
			return nil, err
		}
		plain, decryptErr := prepared.DecryptJSON(wire.Bytes())
		if decryptErr != nil {
			return nil, decryptErr
		}
		result.id, result.text, err = demo.ReadChatJSON(plain)
	}
	if err != nil {
		return nil, err
	}
	result.responseBody = wire.Bytes()
	return result, nil
}
