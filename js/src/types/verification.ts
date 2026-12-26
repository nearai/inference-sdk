import type { Buffer } from 'buffer';
import type { SigningAlgo, SigningIdentity } from './attestation-common';
import type { GatewayAttestation } from './attestation-gateway';
import type { ModelAttestation } from './attestation-model';
import type { CompletionSignature } from './chat';
import type { GatewayCollateral, ModelCollateral } from './collateral';
import type { VerifiedComposeManagerAttestation } from './compose-manager';
import type { E2eeV4EndpointPath } from './e2ee';
import type { Awaitable } from './shared';

export type TcbStatus =
  | 'UpToDate'
  | 'SWHardeningNeeded'
  | 'ConfigurationNeeded'
  | 'ConfigurationAndSWHardeningNeeded'
  | 'OutOfDate'
  | 'OutOfDateConfigurationNeeded'
  | 'TDRelaunchAdvised'
  | 'TDRelaunchAdvisedConfigurationNeeded'
  | 'Revoked'
  | 'Unknown';

export type RuntimeMeasurements = {
  readonly appId?: string;
  readonly mrKms?: string;
  readonly instanceId?: string;
  readonly snpLaunchMeasurement?: string;
  readonly osImageHash?: string;
  readonly composeHash?: string;
};

export type MeasuredDeployment = {
  readonly appCompose: string;
  readonly runtimeMeasurements: RuntimeMeasurements;
  /** Authenticated deployment actions when the model report supplied them. */
  readonly composeManager?: VerifiedComposeManagerAttestation;
};

/** Intel TDX registers measured at boot. */
export type TdxBootMeasurements = {
  mrTd: Uint8Array;
  rtMr0: Uint8Array;
  rtMr1: Uint8Array;
  rtMr2: Uint8Array;
};

/** Facts returned by a quote verifier before SDK policy and binding checks. */
export type TdxQuoteVerificationResult = {
  tcbStatus: TcbStatus;
  advisoryIds: readonly string[];
  debugEnabled: boolean;
  reportData: Uint8Array;
  mrConfigId: Uint8Array;
  rtMr3: Uint8Array;
  /** Required for Golden matching, optional for custom verifiers otherwise. */
  bootMeasurements?: TdxBootMeasurements;
};

export type IntelCpuVerifier = (
  quote: string,
) => Awaitable<TdxQuoteVerificationResult>;

/** Raw SNP report and its embedded certificates in wire order. */
export type SnpReportEvidence = {
  report: Uint8Array;
  /** Empty when the report carries no certificates. */
  certChain: Uint8Array[];
};

/** Authenticated SNP fields used to bind the request and deployment. */
export type SnpReportVerificationResult = {
  reportData: Uint8Array;
  hostData: Uint8Array;
  measurement: Uint8Array;
};

export type AmdCpuVerifier = (
  evidence: SnpReportEvidence,
) => Awaitable<SnpReportVerificationResult>;

export type NvidiaGpuVerifier = (payload: string) => Awaitable<void>;

export type CreateDefaultIntelCpuVerifierParams = {
  /** Collateral base URL. Defaults to Intel PCS. */
  pccsUrl?: string;
};

export type CreateDefaultAmdCpuVerifierParams = {
  /** Base URL for AMD KDS, including any proxy path prefix. */
  kdsUrl?: string;
};

export type CreateDefaultNvidiaGpuVerifierParams = {
  /** GPU attestation POST URL. Defaults to NVIDIA NRAS. */
  nrasUrl?: string;
  /** Public-key GET URL. Defaults to NVIDIA's JWKS. Use only a trusted proxy. */
  jwksUrl?: string;
};

/** @deprecated Use the deployment callback on the Gateway or model verification policy. */
export type DeploymentVerifier = (
  deployment: MeasuredDeployment,
) => Awaitable<void>;

export type TcbPolicy = {
  readonly acceptedTcbStatuses?: readonly TcbStatus[];
};

export type GatewayAttestationPolicy = TcbPolicy;

export type ModelAttestationPolicy = TcbPolicy & {
  readonly gpuEvidence?: 'if-present' | 'required';
};

/** @deprecated Use GatewayAttestationPolicy instead. */
export type AttestationPolicy = GatewayAttestationPolicy;

export type CpuVerifiers = {
  intel?: IntelCpuVerifier;
  amd?: AmdCpuVerifier;
};

export type GpuVerifiers = {
  nvidia?: NvidiaGpuVerifier;
};

export type GatewayAttestationVerifiers = {
  cpu?: CpuVerifiers;
  /** @deprecated Use cpu.intel, which takes precedence when set. */
  readonly tdxQuote?: IntelCpuVerifier;
  /** @deprecated Use gatewayVerification.policy.deployment or inspect the verified deployment directly. */
  readonly deployment?: DeploymentVerifier;
};

export type ModelAttestationVerifiers = {
  cpu?: CpuVerifiers;
  gpu?: GpuVerifiers;
  /** @deprecated Use cpu.intel, which takes precedence when set. */
  readonly tdxQuote?: IntelCpuVerifier;
  /** @deprecated Use gpu.nvidia, which takes precedence when set. */
  readonly gpuEvidence?: NvidiaGpuVerifier;
  /** @deprecated Use modelVerification.policy.deployment or inspect the verified deployment directly. */
  readonly deployment?: DeploymentVerifier;
};

/** Values supplied by the client for a model-attestation request. */
export type ModelClientBinding = {
  /** The caller's expected canonical model when it requests ephemeral keys. */
  readonly ephemeralModel?: string;
  readonly ephemeralSigningAlgo?: SigningAlgo;
  /** Fresh nonce sent in the model-attestation request. */
  readonly nonce: string;
};

export type VerifyModelAttestationParams = {
  readonly collateral?: ModelCollateral;
  readonly attestation: ModelAttestation;
  readonly clientBinding: ModelClientBinding;
  readonly policy?: ModelAttestationPolicy;
  readonly verifiers?: ModelAttestationVerifiers;
};

/** Values supplied or observed by the client for a Gateway attestation request. */
export type GatewayClientBinding = {
  /** Fresh nonce sent in the Gateway-attestation request. */
  readonly nonce: string;
  /** Client-observed TLS SPKI fingerprint for that request, when the runtime exposes it. */
  readonly spkiFingerprint?: string;
};

export type VerifyGatewayAttestationParams = {
  readonly collateral?: GatewayCollateral;
  readonly attestation: GatewayAttestation;
  readonly clientBinding: GatewayClientBinding;
  /** TCB statuses accepted for this Gateway attestation. */
  readonly policy?: GatewayAttestationPolicy;
  readonly verifiers?: GatewayAttestationVerifiers;
};

/** Measurements extracted from an authenticated quote and normalized to Buffers. */
export type VerifiedTdxQuote = Omit<
  TdxQuoteVerificationResult,
  'reportData' | 'mrConfigId' | 'rtMr3'
> & {
  reportData: Buffer;
  mrConfigId: Buffer;
  rtMr3: Buffer;
};

/** TLS binding established by Gateway attestation verification. */
export type GatewayTlsBinding =
  | { readonly kind: 'none' }
  | {
      /** The quote-bound fingerprint matched the TLS peer observed by the client. */
      readonly kind: 'attested';
      readonly spkiFingerprint: string;
    };

export type GpuEvidenceStatus = 'not_provided' | 'verified';

/** Measurements and identity established by a successful attestation check. */
export type VerifiedAttestationEvidence = {
  bootMeasurements?: TdxBootMeasurements;
  /** Verified signer that a later response signature must match. */
  readonly signer: Readonly<SigningIdentity>;
  /** Intel TCB status. AMD uses UpToDate for compatibility. */
  readonly tcbStatus: TcbStatus;
  readonly advisoryIds: readonly string[];
  /** Deployment measurements authenticated by hardware evidence. */
  readonly deployment: MeasuredDeployment;
};

/** Result returned by a successful `verifyModelAttestation` call. */
export type VerifiedModelAttestation = VerifiedAttestationEvidence & {
  /** Original report retained for inspection. Use the verified fields for trust decisions. */
  readonly report: ModelAttestation;
  /** A supplied NVIDIA payload was verified, or the CVM did not provide one. */
  readonly gpuEvidence: GpuEvidenceStatus;
  /** Quote-bound model public key available for the selected E2EE protocol. */
  readonly signingPublicKey?: string;
  /** Routing pin binding the model name, ML-DSA signer and X-Wing key. */
  readonly modelKeyId?: string;
};

/** Result returned by a successful `verifyGatewayAttestation` call. */
export type VerifiedGatewayAttestation = VerifiedAttestationEvidence & {
  /** Original report retained for inspection. Use the verified fields for trust decisions. */
  readonly report: GatewayAttestation;
  /** TLS binding established from the quote layout returned by Cloud API. */
  readonly tlsBinding: GatewayTlsBinding;
};

export type ModelResponseContext = {
  readonly endpointPath: E2eeV4EndpointPath;
  readonly requestNonce: Uint8Array;
};

export type VerifyModelResponseParams = Partial<ModelResponseContext> & {
  readonly requestBody: Uint8Array;
  readonly responseBody: Uint8Array;
  readonly signature: CompletionSignature;
  /** Model-attestation result whose signer must match `signature`. */
  readonly attestation: VerifiedModelAttestation;
};

export type VerifyGatewayResponseParams = {
  readonly responseId?: string;
  readonly requestBody: Uint8Array;
  readonly responseBody: Uint8Array;
  readonly signature: CompletionSignature;
  /** Gateway-attestation result whose signer must match `signature`. */
  readonly attestation: VerifiedGatewayAttestation;
};
