import type { NvidiaJwks } from './nvidia';
import type {
  VerifyGatewayAttestationParams,
  VerifyModelAttestationParams,
} from './verification';

/** Original PCS/PCCS response body and HTTP headers. */
export type IntelPcsResponse = {
  body: Uint8Array;
  headers: Record<string, string>;
};

export type IntelTdxCollateral = {
  pckCrl: IntelPcsResponse;
  tcbInfo: IntelPcsResponse;
  qeIdentity: IntelPcsResponse;
  rootCaCrl: Uint8Array;
  /** Needed when the quote omits its PCK certificate chain. */
  pckCertificate?: IntelPcsResponse;
};

export type CpuVerificationMaterials = {
  kind: 'intel';
  collateral: IntelTdxCollateral;
};

export type GpuVerificationMaterials = {
  kind: 'nvidia';
  /** Exact request body sent to NRAS for this JWT. */
  requestPayload: string;
  attestationJwt: string;
  /** Public keys obtained independently from a trusted NVIDIA key source. */
  trustedJwks: NvidiaJwks;
};

export type GatewayVerificationMaterials = {
  cpu: CpuVerificationMaterials;
};

export type VerifyGatewayAttestationLocalParams = Omit<
  VerifyGatewayAttestationParams,
  'verifiers'
> & { materials: GatewayVerificationMaterials };

export type ModelVerificationMaterials = {
  cpu: CpuVerificationMaterials;
  gpu?: GpuVerificationMaterials;
  composeManager?: CpuVerificationMaterials;
};

export type VerifyModelAttestationLocalParams = Omit<
  VerifyModelAttestationParams,
  'verifiers'
> & { materials: ModelVerificationMaterials };
