import type { NvidiaJwks } from './nvidia';

/** Original PCS/PCCS response body and the headers needed for verification. */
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

/** Raw KDS response bodies. Supply VCEK and chain only for reports without certificates. */
export type AmdSnpCollateral = {
  crl: Uint8Array;
  vcek?: Uint8Array;
  chain?: Uint8Array;
};

export type CpuCollateral =
  | { kind: 'intel'; collateral: IntelTdxCollateral }
  | { kind: 'amd'; collateral: AmdSnpCollateral };

export type GpuCollateral = {
  kind: 'nvidia';
  /** Exact request body sent to NRAS for this JWT. */
  requestPayload: string;
  attestationJwt: string;
  /** Public keys obtained independently from a trusted NVIDIA key source. */
  trustedJwks: NvidiaJwks;
};

export type GatewayCollateral = {
  cpu: CpuCollateral;
};

export type ModelCollateral = {
  cpu: CpuCollateral;
  gpu?: GpuCollateral;
  composeManager?: CpuCollateral;
};
