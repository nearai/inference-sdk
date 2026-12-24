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
	// GoldenMeasurements checks all verified reports before inference. Nil disables this check.
	GoldenMeasurements GoldenMeasurementsVerifier
	// Deprecated: Use ModelVerification.Policy.Deployment.
	DeploymentPolicy func(context.Context, string, MeasuredDeployment) error
}

// PreflightOptions configures a single VerifyDeployment call.
// Set ModelKeyMode to "ephemeral" to require an attested process key.
// OHTTP requires a verified Gateway key configuration.
type PreflightOptions struct {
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

// ModelKey is a model public key for routing and optional end-to-end encryption.
// Use the key returned by VerifyDeployment or authenticate it independently.
type ModelKey = E2EEModelKey

// ChatCompletionOptions configures a standalone Chat request.
// Supply an authenticated ModelKey for routing or E2EE. Configure TLS pinning
// or OHTTP on HTTPClient.Transport. Use a fresh Receipt for each captured call.
type ChatCompletionOptions struct {
	ClientOptions
	MaxRetries   int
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
	MaxRetries int
	E2EE       bool
	ModelKey   *ModelKey
	Receipt    *ResponseReceipt
}

// ResponseOptions configures a standalone Responses request.
// An optional ModelKey pins routing to the selected model.
type ResponseOptions struct {
	ClientOptions
	MaxRetries int
	ModelKey   *ModelKey
	Receipt    *ResponseReceipt
}

// MessageOptions configures a standalone Messages request.
type MessageOptions struct {
	ClientOptions
	MaxRetries int
	Receipt    *ResponseReceipt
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
	if o.SigningAlgo != Ed25519 && o.SigningAlgo != ECDSA {
		err := invalidOption("SigningAlgo", "unsupported_value")
		err.Details["expected"] = "ed25519 or ecdsa"
		return err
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
