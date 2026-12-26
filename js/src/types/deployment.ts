import type { ModelKey } from '../encryption/model-key';
import type {
  GoldenMeasurementsResult,
  GoldenMeasurementsVerifier,
} from '../golden';
import type { SigningAlgo } from './attestation-common';
import type { CloudApiOptions } from './cloud-api';
import type { ModelKeyOptions } from './e2ee';
import type { Awaitable } from './shared';
import type {
  GatewayAttestationPolicy,
  GatewayAttestationVerifiers,
  MeasuredDeployment,
  ModelAttestationPolicy,
  ModelAttestationVerifiers,
  VerifiedGatewayAttestation,
  VerifiedModelAttestation,
} from './verification';

/** Check the Gateway before requesting model information. */
export type GatewayDeploymentPolicy = (
  deployment: MeasuredDeployment,
) => Awaitable<void>;

/** Check a verified model deployment against the requested model ID. */
export type DeploymentPolicy = (
  params: DeploymentPolicyParams,
) => Awaitable<void>;

export type DeploymentPolicyParams = {
  readonly model: string;
  readonly deployment: MeasuredDeployment;
};

export type GatewayVerificationPolicy = GatewayAttestationPolicy & {
  readonly deployment?: GatewayDeploymentPolicy;
};

export type ModelVerificationPolicy = ModelAttestationPolicy & {
  readonly deployment?: DeploymentPolicy;
};

/** Gateway checks shared by all transports. */
export type GatewaySettings = {
  readonly policy?: GatewayVerificationPolicy;
  readonly verifiers?: GatewayAttestationVerifiers;
};

/** Verification policy and hardware verifiers for model reports. */
export type ModelVerificationOptions = {
  readonly policy?: ModelVerificationPolicy;
  readonly verifiers?: ModelAttestationVerifiers;
};

/** The Gateway signs OHTTP key attestations with Ed25519. */
type OhttpOptions =
  | {
      /** Verify the OHTTP key configuration. Clients also use it for inference. */
      readonly ohttp?: false;
      /** Signing and field-encryption algorithm. Defaults to ed25519. */
      readonly signingAlgo?: SigningAlgo;
    }
  | {
      readonly ohttp: true;
      /** OHTTP requires Ed25519 evidence. Defaults to ed25519. */
      readonly signingAlgo?: 'ed25519';
    };

/** Settings shared by the client and standalone deployment verification. */
export type DeploymentSettings<Gateway = GatewaySettings> = Omit<
  CloudApiOptions,
  'fetch'
> &
  OhttpOptions &
  ModelKeyOptions & {
    /** Set true to check Gateway and model evidence against the production catalog, or supply a verifier. Defaults to false. */
    goldenMeasurements?: boolean | GoldenMeasurementsVerifier;
    readonly gatewayVerification?: Gateway;
    readonly modelVerification?: ModelVerificationOptions;
  };

export type VerifyOptions = {
  /** Refresh this model's attestation and the online Golden catalog when enabled. */
  readonly forceRefresh?: boolean;
};

/** Reports that passed attestation and deployment policy checks. */
export type DeploymentEvidence = {
  readonly gateway: VerifiedGatewayAttestation;
  /** Verified model reports. Empty for Gateway-only models. */
  readonly models: readonly VerifiedModelAttestation[];
  /** Unix time in milliseconds when verification completed. */
  readonly verifiedAt: number;
};

/** Verified deployment, including the Golden match when enabled. */
export type AttestationVerificationResult = DeploymentEvidence & {
  goldenMeasurements?: GoldenMeasurementsResult;
  /** Selected routing and encryption key for this deployment, if available. */
  modelKey?: ModelKey;
  /** Authenticated OHTTP key configuration when OHTTP was requested. */
  ohttpKeyConfig?: Uint8Array;
};

export type VerifyDeploymentOptions<Gateway> = DeploymentSettings<Gateway> &
  VerifyOptions;

/** Check the deployment for a model without sending a prompt. */
export type VerifyDeployment<Options> = (
  model: string,
  options?: Options,
) => Promise<AttestationVerificationResult>;
