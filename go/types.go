// Package nearai provides verified NEAR AI Chat Completions, including streaming,
// deployment attestation, response signatures, E2EE, and OHTTP.
package nearai

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

const DefaultBaseURL = "https://cloud-api.near.ai/v1"
const amdKDSAPIURL = "https://kdsintf.amd.com"
const NoAliasingHeader = "X-No-Aliasing"

type SigningAlgo string

const (
	Ed25519 SigningAlgo = "ed25519"
	ECDSA   SigningAlgo = "ecdsa"
	MLDSA65 SigningAlgo = "ml-dsa-65"
	MLDSA87 SigningAlgo = "ml-dsa-87"
)

type SigningIdentity struct {
	SigningAlgo    SigningAlgo `json:"signingAlgo"`
	SigningAddress string      `json:"signingAddress"`
}
type Attestation struct {
	VMConfig                  string
	ComposeManagerAttestation *ComposeManagerAttestation
	Nonce                     string
	Signer                    SigningIdentity
	DstackAttestation         string
	IntelQuote                string
	EventLog                  json.RawMessage
	AppCompose                string
	ReportedQuoteData         string
	SigningPublicKey          string
	EncryptionPublicKey       string
	NvidiaPayload             *string
	SPKIFingerprint           string
	ModelName                 string
	KeyMode                   string
	InstanceID                string
}
type ClientBinding struct {
	Nonce           string
	SPKIFingerprint string
	// ModelName and KeyMode identify the requested ephemeral evidence.
	ModelName   string
	KeyMode     string
	SigningAlgo SigningAlgo
}
type OHTTPAttestation struct {
	SigningAlgo SigningAlgo `json:"signing_algo"`
	SigningKey  string      `json:"signing_key"`
	KeyConfig   string      `json:"key_config"`
	Signature   string      `json:"signature"`
}
type FetchedGatewayAttestation struct {
	Attestation      Attestation
	ClientBinding    ClientBinding
	OHTTPAttestation *OHTTPAttestation
}
type FetchedModelAttestations struct {
	Attestations       []Attestation
	ClientBinding      ClientBinding
	ServingAttestation *Attestation
	OHTTPAttestation   *OHTTPAttestation
}
type ModelMetadata struct {
	ModelID              string `json:"model_id"`
	ProviderType         string `json:"provider_type"`
	AttestationSupported bool   `json:"attestation_supported"`
}
type CompletionSignature struct {
	Kind       string          `json:"kind"`
	SignedText string          `json:"signedText"`
	Signature  string          `json:"signature"`
	Signer     SigningIdentity `json:"signer"`
}

// TDXBootMeasurements holds the boot registers matched against a Golden catalog.
type TDXBootMeasurements struct {
	MRTD, RTMR0, RTMR1, RTMR2 []byte
}

type QuoteVerificationResult struct {
	BootMeasurements              TDXBootMeasurements
	TCBStatus                     string
	AdvisoryIDs                   []string
	DebugEnabled                  bool
	ReportData, MRConfigID, RTMR3 []byte
}
type RuntimeMeasurements struct{ OSImageHash, ComposeHash, SNPLaunchMeasurement, AppID, MRKMS, InstanceID string }
type MeasuredDeployment struct {
	ComposeManager      *VerifiedComposeManagerAttestation
	AppCompose          string
	RuntimeMeasurements RuntimeMeasurements
}
type AttestationPolicy struct {
	AcceptedTCBStatuses []string
	RequireGPUEvidence  bool
}

// IntelCPUVerifier authenticates a hex-encoded Intel TDX quote.
type IntelCPUVerifier func(context.Context, string) (QuoteVerificationResult, error)

// SNPReportEvidence contains an unverified AMD report and its embedded certificates.
// CertChain is empty when certificates must be obtained separately.
type SNPReportEvidence struct {
	Report    []byte
	CertChain [][]byte
}

// SNPReportVerificationResult holds authenticated fields from an AMD SEV-SNP report.
type SNPReportVerificationResult struct {
	ReportData  []byte // 64 bytes
	HostData    []byte // 32 bytes
	Measurement []byte // 48 bytes
}

// AMDCPUVerifier authenticates an AMD SEV-SNP report.
type AMDCPUVerifier func(context.Context, SNPReportEvidence) (SNPReportVerificationResult, error)

// NVIDIAGPUVerifier authenticates the NVIDIA evidence payload.
type NVIDIAGPUVerifier func(context.Context, string) error

// CPUVerifiers selects the callback for each CPU vendor.
type CPUVerifiers struct {
	Intel IntelCPUVerifier
	AMD   AMDCPUVerifier
}

// GPUVerifiers selects the callback for each GPU vendor.
type GPUVerifiers struct {
	NVIDIA NVIDIAGPUVerifier
}

// DeploymentVerifier inspects read-only evidence and returns an error to reject it.
type DeploymentVerifier func(context.Context, MeasuredDeployment) error

// VerificationOptions selects verifiers by hardware vendor. Unset callbacks use
// the built-in verifiers. Collateral is incompatible with CPU and GPU callbacks.
type VerificationOptions struct {
	// Collateral disables SDK lookups. Supply *ModelCollateral or *GatewayCollateral.
	Collateral         VerificationCollateral
	Policy             AttestationPolicy
	CPU                CPUVerifiers
	GPU                GPUVerifiers
	DeploymentVerifier DeploymentVerifier

	// Deprecated: Use CPU.Intel. This field is ignored when CPU.Intel is set.
	QuoteVerifier QuoteVerifier
	// Deprecated: Use GPU.NVIDIA. This field is ignored when GPU.NVIDIA is set.
	GPUVerifier GPUEvidenceVerifier
}
type VerifiedAttestation struct {
	BootMeasurements TDXBootMeasurements
	// Report is the original decoded attestation for read-only inspection.
	Report                Attestation
	Signer                SigningIdentity
	TCBStatus             string
	AdvisoryIDs           []string
	Deployment            MeasuredDeployment
	DeploymentProvenance  string
	GPUEvidence           string
	SigningPublicKey      string
	ModelKeyID            string
	SPKIFingerprint       string
	ModelName, InstanceID string
}

// VerifyOptions controls how VerifyWithOptions uses cached verification data.
type VerifyOptions struct {
	// Refresh this model's attestation and the online Golden catalog when enabled.
	ForceRefresh bool
}

type AttestationVerificationResult struct {
	GoldenMeasurements *GoldenMeasurementsResult
	Gateway            *VerifiedAttestation
	Models             []VerifiedAttestation
	VerifiedAt         time.Time
}
type VerifiedCompletionResult struct {
	ID string
	// Deprecated: use ID. CompletionID contains the same value.
	CompletionID  string
	SignatureKind string
	Signature     CompletionSignature
	// Attestation contains Gateway evidence for gateway receipts and is nil for Direct.
	// For provider_tee receipts, this field holds the report selected for the request
	// key. Its use for model receipts is deprecated. Use Attestations instead.
	Attestation *VerifiedAttestation
	// Attestations contains every matching verified model deployment for provider_tee
	// receipts. It is empty for Gateway receipts.
	Attestations []VerifiedAttestation
}

// ClientOptions configures evidence retrieval. HTTPClient is borrowed, never closed.
// A custom transport is part of the trust boundary and must perform normal TLS verification.
type ClientOptions struct {
	// API Key is optional. Gateway and direct reports omit authentication;
	// model reports through the Gateway use it for organization access.
	APIKey     string
	BaseURL    string
	Headers    http.Header
	HTTPClient *http.Client
}
type FetchOptions struct {
	KeyMode           string // "ephemeral" selects an attested process key.
	SigningAlgo       SigningAlgo
	SigningAddress    string
	DisableTLSBinding bool
}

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
	// MaxRetries is the number of extra inference attempts. The default is zero.
	MaxRetries          int
	SigningAlgo         SigningAlgo
	E2EE                bool
	E2EEVersion         E2EEVersion
	ModelKeyMode        string // "ephemeral" requires model E2EE v4 through the Gateway.
	OHTTP               bool
	DisableTLSBinding   bool
	AttestationTTL      *time.Duration
	ResponseTTL         *time.Duration
	GatewayVerification VerificationOptions
	ModelVerification   VerificationOptions
	// GoldenMeasurements checks all verified reports before inference. Nil disables this check.
	GoldenMeasurements GoldenMeasurementsVerifier
	DeploymentPolicy   func(context.Context, string, MeasuredDeployment) error
}

type VerifiedDirectModelAttestations struct {
	ServingAttestation VerifiedAttestation
	Attestations       []VerifiedAttestation
	SPKIFingerprints   []string
}
