import type { Buffer } from 'buffer';
import type { SigningIdentity } from './attestation-common';
import type { GatewayAttestation } from './attestation-gateway';
import type { ModelAttestation } from './attestation-model';
import type { CompletionSignature } from './chat';
import type { GatewayCollateral, ModelCollateral } from './collateral';
import type { VerifiedComposeManagerAttestation } from './compose-manager';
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
  /** Collateral base URL. Defaults to the NEAR AI proxy in browsers and Intel in Node.js. */
  pccsUrl?: string;
};

export type CreateDefaultAmdCpuVerifierParams = {
  /** Base URL for AMD KDS, including any proxy path prefix. */
  kdsUrl?: string;
};

export type CreateDefaultNvidiaGpuVerifierParams = {
  /** GPU attestation POST URL. Defaults to the NEAR AI proxy in browsers and NVIDIA NRAS in Node.js. */
  nrasUrl?: string;
  /** Public-key GET URL. Defaults to NVIDIA's JWKS. Use only a trusted proxy. */
  jwksUrl?: string;
};

/** @deprecated Use IntelCpuVerifier. */
export type TdxQuoteVerifier = IntelCpuVerifier;
/** @deprecated Use NvidiaGpuVerifier. */
export type GpuEvidenceVerifier = NvidiaGpuVerifier;
/** @deprecated Use CreateDefaultIntelCpuVerifierParams. */
export type CreateTdxQuoteVerifierParams = CreateDefaultIntelCpuVerifierParams;
/** @deprecated Use CreateDefaultNvidiaGpuVerifierParams. */
export type CreateGpuEvidenceVerifierParams =
  CreateDefaultNvidiaGpuVerifierParams;

export type DeploymentVerifier = (
  deployment: MeasuredDeployment,
) => Awaitable<void>;

export type AttestationPolicy = {
  readonly acceptedTcbStatuses?: readonly TcbStatus[];
};

export type ModelAttestationPolicy = AttestationPolicy & {
  readonly gpuEvidence?: 'if-present' | 'required';
};

export type CpuVerifiers = {
  intel?: IntelCpuVerifier;
  amd?: AmdCpuVerifier;
};

export type GpuVerifiers = {
  nvidia?: NvidiaGpuVerifier;
};

export type AttestationVerifiers = {
  cpu?: CpuVerifiers;
  /** @deprecated Use cpu.intel, which takes precedence when set. */
  readonly tdxQuote?: IntelCpuVerifier;
  readonly deployment?: DeploymentVerifier;
};

export type ModelAttestationVerifiers = AttestationVerifiers & {
  gpu?: GpuVerifiers;
  /** @deprecated Use gpu.nvidia, which takes precedence when set. */
  readonly gpuEvidence?: NvidiaGpuVerifier;
};

/** Values supplied by the client for a model-attestation request. */
export type ModelClientBinding = {
  /** The caller's expected canonical model when it requests ephemeral keys. */
  readonly ephemeralModel?: string;
  readonly ephemeralSigningAlgo?: SigningIdentity['signingAlgo'];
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
  readonly policy?: AttestationPolicy;
  readonly verifiers?: AttestationVerifiers;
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
export type DeploymentProvenanceStatus = 'not_checked' | 'verified';

/** Measurements and identity established by a successful attestation check. */
export type VerifiedAttestationEvidence = {
  bootMeasurements?: TdxBootMeasurements;
  /** Verified signer that a later response signature must match. */
  readonly signer: Readonly<SigningIdentity>;
  /** CPU TCB status accepted under the applied policy. */
  readonly tcbStatus: TcbStatus;
  readonly advisoryIds: readonly string[];
  /** Deployment measurements authenticated by hardware evidence. */
  readonly deployment: MeasuredDeployment;
  /** `verified` when a supplied deployment verifier accepted the deployment. */
  readonly deploymentProvenance: DeploymentProvenanceStatus;
};

/** Result returned by a successful `verifyModelAttestation` call. */
export type VerifiedModelAttestation = VerifiedAttestationEvidence & {
  /** Original report retained for inspection. Use the verified fields for trust decisions. */
  readonly report: ModelAttestation;
  /** A supplied NVIDIA payload was verified, or the CVM did not provide one. */
  readonly gpuEvidence: GpuEvidenceStatus;
  /** Quote-bound model public key available for the selected E2EE protocol. */
  readonly signingPublicKey?: string;
  /** Quote-bound key identifier for encrypted model receipts. */
  readonly modelKeyId?: string;
};

/** Result returned by a successful `verifyGatewayAttestation` call. */
export type VerifiedGatewayAttestation = VerifiedAttestationEvidence & {
  /** Original report retained for inspection. Use the verified fields for trust decisions. */
  readonly report: GatewayAttestation;
  /** TLS binding established from the quote layout returned by Cloud API. */
  readonly tlsBinding: GatewayTlsBinding;
};

export type VerifyModelResponseParams = {
  /** Original endpoint and 16-byte request nonce for encrypted ML-DSA receipts. */
  readonly endpointPath?: import('./e2ee').E2eeV4EndpointPath;
  readonly requestNonce?: Uint8Array;
  readonly requestBody: Uint8Array;
  readonly responseBody: Uint8Array;
  readonly signature: CompletionSignature;
  /** Model-attestation result whose signer must match `signature`. */
  readonly attestation: VerifiedModelAttestation;
};

export type VerifyGatewayResponseParams = {
  /** Original response ID, required for ML-DSA receipts. */
  readonly responseId?: string;
  readonly requestBody: Uint8Array;
  readonly responseBody: Uint8Array;
  readonly signature: CompletionSignature;
  /** Gateway-attestation result whose signer must match `signature`. */
  readonly attestation: VerifiedGatewayAttestation;
};
