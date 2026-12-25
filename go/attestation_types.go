package nearai

import (
	"context"
	"encoding/json"
)

type SigningAlgo string

const (
	Ed25519 SigningAlgo = "ed25519"
	ECDSA   SigningAlgo = "ecdsa"
	MLDSA65 SigningAlgo = "ml-dsa-65"
	MLDSA87 SigningAlgo = "ml-dsa-87"
)

func (a SigningAlgo) addressSize() int {
	switch a {
	case Ed25519:
		return 32
	case ECDSA:
		return 20
	case MLDSA65, MLDSA87:
		return 64
	default:
		return 0
	}
}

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
	Attestations  []Attestation
	ClientBinding ClientBinding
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

// GatewayVerificationPolicy specifies which Gateway evidence a caller accepts.
type GatewayVerificationPolicy struct {
	AcceptedTCBStatuses []string
	// Deployment runs before model lookup with an empty model ID.
	// Return an error to reject the Gateway deployment.
	Deployment func(ctx context.Context, model string, deployment MeasuredDeployment) error
}

// ModelVerificationPolicy specifies which model evidence a caller accepts.
type ModelVerificationPolicy struct {
	// Intel reports use the verifier's TCB status. AMD SEV-SNP reports
	// use "UpToDate" for compatibility after successful verification.
	AcceptedTCBStatuses []string
	RequireGPUEvidence  bool
	// Deployment receives the requested model ID for each verified report.
	// Return an error to reject the model deployment.
	Deployment func(ctx context.Context, model string, deployment MeasuredDeployment) error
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

// AMDCPUVerifier authenticates an AMD SEV-SNP report. Custom verifiers
// must enforce their own minimum firmware baseline.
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

// GatewayVerificationOptions configures Gateway CPU verification.
// By default the SDK verifies the Gateway's Intel TDX quote.
type GatewayVerificationOptions struct {
	// Collateral disables SDK lookups and cannot be combined with CPU callbacks.
	Collateral *GatewayCollateral
	Policy     GatewayVerificationPolicy
	CPU        CPUVerifiers

	// Deprecated: Set Policy.Deployment for inference or VerifyDeployment.
	// For individual attestations, inspect the returned Deployment.
	DeploymentVerifier DeploymentVerifier
	// Deprecated: Use CPU.Intel. This field is ignored when CPU.Intel is set.
	QuoteVerifier QuoteVerifier
}

// ModelVerificationOptions selects verifiers by hardware vendor. Unset callbacks use
// the built-in verifiers. Collateral is incompatible with CPU and GPU callbacks.
type ModelVerificationOptions struct {
	// Collateral disables SDK lookups. Supply *ModelCollateral.
	Collateral VerificationCollateral
	Policy     ModelVerificationPolicy
	CPU        CPUVerifiers
	GPU        GPUVerifiers

	// Deprecated: Set Policy.Deployment for inference or VerifyDeployment.
	// For individual attestations, inspect the returned Deployment.
	DeploymentVerifier DeploymentVerifier
	// Deprecated: Use CPU.Intel. This field is ignored when CPU.Intel is set.
	QuoteVerifier QuoteVerifier
	// Deprecated: Use GPU.NVIDIA. This field is ignored when GPU.NVIDIA is set.
	GPUVerifier GPUEvidenceVerifier
}
type VerifiedAttestation struct {
	BootMeasurements TDXBootMeasurements
	// Report is the original decoded attestation for read-only inspection.
	Report Attestation
	Signer SigningIdentity
	// TCBStatus and AdvisoryIDs are Intel verifier results. For AMD SEV-SNP
	// they are mapped to "UpToDate" and an empty advisory list.
	TCBStatus        string
	AdvisoryIDs      []string
	Deployment       MeasuredDeployment
	GPUEvidence      string
	SigningPublicKey string
	// ModelKeyID binds the model name and both public keys for X-Wing routing.
	ModelKeyID            string
	SPKIFingerprint       string
	ModelName, InstanceID string
}
