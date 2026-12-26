package nearai

import (
	"context"
	"strconv"
	"time"
)

// E2EEVersion selects the end-to-end encryption wire protocol version.
type E2EEVersion int

const (
	E2EEVersion3 E2EEVersion = 3
	E2EEVersion4 E2EEVersion = 4
)

// InferenceOptions configures the Gateway inference client. Nil TTLs
// default to one hour; a pointer to zero disables the corresponding cache.
type InferenceOptions struct {
	ClientOptions
	// MaxRetries is the number of extra inference and Cloud API attempts. The default is zero.
	MaxRetries          int
	SigningAlgo         SigningAlgo
	E2EE                bool
	E2EEVersion         E2EEVersion
	ModelKeyMode        string // "ephemeral" requires model E2EE v4 through the Gateway.
	OHTTP               bool
	DisableTLSBinding   bool
	AttestationTTL      *time.Duration
	ResponseTTL         *time.Duration
	GatewayVerification GatewayVerificationOptions
	ModelVerification   ModelVerificationOptions
	// GoldenMeasurements checks the Gateway and the returned model evidence.
	// For encrypted ML-DSA this is the selected model. Nil disables this check.
	GoldenMeasurements GoldenMeasurementsVerifier
	// Deprecated: Use ModelVerification.Policy.Deployment.
	DeploymentPolicy func(context.Context, string, MeasuredDeployment) error
}

// VerifyDeploymentOptions configures a single VerifyDeployment call.
// Set ModelKeyMode to "ephemeral" to require an attested process key.
// OHTTP requires a verified Gateway key configuration.
type VerifyDeploymentOptions struct {
	ClientOptions
	MaxRetries          int
	SigningAlgo         SigningAlgo
	ModelKeyMode        string
	OHTTP               bool
	DisableTLSBinding   bool
	GatewayVerification GatewayVerificationOptions
	ModelVerification   ModelVerificationOptions
	GoldenMeasurements  GoldenMeasurementsVerifier
}

// ChatCompletionOptions configures a standalone Chat request.
// Supply an authenticated ModelKey for routing or E2EE. Configure TLS pinning
// or OHTTP on HTTPClient.Transport. Use a fresh Receipt for each captured call.
type ChatCompletionOptions struct {
	ClientOptions
	MaxRetries   int
	SigningAlgo  SigningAlgo
	E2EE         bool
	E2EEVersion  E2EEVersion
	ModelKeyMode string
	ModelKey     *ModelKey
	Receipt      *ResponseReceipt
}

// EmbeddingOptions configures a standalone Embeddings request.
// E2EE uses v4 and requires an authenticated ModelKey.
type EmbeddingOptions struct {
	ClientOptions
	MaxRetries  int
	SigningAlgo SigningAlgo
	E2EE        bool
	ModelKey    *ModelKey
	Receipt     *ResponseReceipt
}

// ImageGenerationOptions configures image generation with optional E2EE v4.
type ImageGenerationOptions = EmbeddingOptions

// ResponseOptions configures a standalone Responses request.
// An optional ModelKey pins routing to the selected model.
type ResponseOptions struct {
	ClientOptions
	MaxRetries  int
	SigningAlgo SigningAlgo
	ModelKey    *ModelKey
	Receipt     *ResponseReceipt
}

// MessageOptions configures a standalone Messages request.
type MessageOptions struct {
	ClientOptions
	MaxRetries  int
	SigningAlgo SigningAlgo
	Receipt     *ResponseReceipt
}

// SystemOneOptions configures a standalone System One request.
type SystemOneOptions = ResponseOptions

func cacheTTL(ttl *time.Duration) time.Duration {
	if ttl == nil {
		return time.Hour
	}
	return *ttl
}

func (o InferenceOptions) validateSessionOptions() error {
	if o.OHTTP && o.SigningAlgo != Ed25519 {
		err := invalidOption("SigningAlgo", "unsupported_value")
		err.Details["expected"] = "ed25519 when OHTTP is enabled"
		err.Details["actual"] = string(o.SigningAlgo)
		return err
	}
	if o.SigningAlgo.addressSize() == 0 {
		err := invalidOption("SigningAlgo", "unsupported_value")
		err.Details["expected"] = "ed25519, ecdsa, ml-dsa-65 or ml-dsa-87"
		return err
	}
	if o.SigningAlgo.isMLDSA() && o.ModelKeyMode == "" && o.requiresModelEvidence() {
		return failure("policy.model_attestation_required", nil)
	}
	if cacheTTL(o.AttestationTTL) < 0 {
		return invalidOption("AttestationTTL", "unsupported_value")
	}
	if cacheTTL(o.ResponseTTL) < 0 {
		return invalidOption("ResponseTTL", "unsupported_value")
	}
	if o.MaxRetries < 0 {
		return detail("api.invalid_input", "field", "MaxRetries")
	}
	if o.ModelKeyMode != "" && o.ModelKeyMode != "ephemeral" {
		return invalidOption("ModelKeyMode", "unsupported_value")
	}
	return nil
}

func (o InferenceOptions) validateEncryption() error {
	if o.SigningAlgo.isMLDSA() && o.E2EEVersion == E2EEVersion3 {
		return invalidOption("E2EEVersion", "unsupported_value")
	}
	if o.E2EEVersion != 0 && o.E2EEVersion != E2EEVersion3 && o.E2EEVersion != E2EEVersion4 {
		err := invalidOption("E2EEVersion", "unsupported_value")
		err.Details["expected"] = "3 or 4"
		err.Details["actual"] = strconv.Itoa(int(o.E2EEVersion))
		return err
	}
	if o.ModelKeyMode != "" && (o.ModelKeyMode != "ephemeral" || !o.E2EE || o.E2EEVersion == E2EEVersion3) {
		err := invalidOption("ModelKeyMode", "unsupported_value")
		err.Details["expected"] = "ephemeral with model E2EE v4 through the Gateway"
		return err
	}
	return nil
}
