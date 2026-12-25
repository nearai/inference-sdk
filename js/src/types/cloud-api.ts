import type * as v from 'valibot';
import type {
  CloudApiCompletionSignatureResultSchema,
  CloudApiGatewayAttestationSchema,
  CloudApiModelAttestationSchema,
  CloudApiModelMetadataResponseSchema,
  DecimalPriceSchema,
  ModelArchitectureSchema,
  ModelCatalogEntrySchema,
  ModelCatalogMetadataSchema,
  ModelCatalogPricingSchema,
  ModelCatalogSchema,
  ModelDatacenterSchema,
  ModelListSchema,
  ModelOpenRouterSchema,
  ModelPricingSchema,
  ModelSchema,
  ModelTopProviderSchema,
  UpcomingCatalogPricingSchema,
  UpcomingModelPricingSchema,
} from '../schemas';
import type { SigningIdentity } from './attestation-common';
import type { GatewayAttestation } from './attestation-gateway';
import type { ModelAttestation } from './attestation-model';
import type { CompletionSignatureReference } from './chat';
import type {
  GatewayClientBinding,
  ModelClientBinding,
  VerifiedModelAttestation,
} from './verification';

/**
 * Optional authentication for model reports, metadata, signature, and inference requests.
 * Gateway reports omit Authorization, api-key, and x-api-key headers.
 * Only a configured `apiKey` or Authorization header supplies bearer authorization.
 * Request-specific Authorization is ignored. Other headers can be overridden per request.
 */
export type AttestationClientOptions = {
  readonly baseUrl?: string;
  readonly apiKey?: string;
  /** Additional request headers, subject to the authentication rules above. */
  readonly headers?: HeadersInit;
  /**
   * Transport for model reports, metadata, and signatures.
   * Gateway reports use the default transport to capture their TLS peer.
   */
  readonly fetch?: typeof globalThis.fetch;
};

export type ModelPricing = v.InferOutput<typeof ModelPricingSchema>;
export type UpcomingModelPricing = v.InferOutput<
  typeof UpcomingModelPricingSchema
>;
export type ModelArchitecture = v.InferOutput<typeof ModelArchitectureSchema>;
export type ModelTopProvider = v.InferOutput<typeof ModelTopProviderSchema>;
export type ModelDatacenter = v.InferOutput<typeof ModelDatacenterSchema>;
export type ModelOpenRouter = v.InferOutput<typeof ModelOpenRouterSchema>;
export type Model = v.InferOutput<typeof ModelSchema>;
export type ModelList = v.InferOutput<typeof ModelListSchema>;

export type DecimalPrice = v.InferOutput<typeof DecimalPriceSchema>;
export type ModelCatalogPricing = v.InferOutput<
  typeof ModelCatalogPricingSchema
>;
export type UpcomingCatalogPricing = v.InferOutput<
  typeof UpcomingCatalogPricingSchema
>;
export type ModelCatalogMetadata = v.InferOutput<
  typeof ModelCatalogMetadataSchema
>;
export type ModelCatalogEntry = v.InferOutput<typeof ModelCatalogEntrySchema>;
export type ModelCatalog = v.InferOutput<typeof ModelCatalogSchema>;

export type ModelCatalogParams = {
  readonly limit?: number;
  readonly offset?: number;
};

/** Catalog metadata used to select model or Gateway-only verification. */
export type ModelMetadata = v.InferOutput<
  typeof CloudApiModelMetadataResponseSchema
>['metadata'];

export type FetchModelAttestationsParams = {
  readonly keyMode?: 'ephemeral';
  readonly model: string;
  readonly signingAlgo?: SigningIdentity['signingAlgo'];
  readonly signingAddress?: string;
};

export type FindModelAttestationsForSignatureParams = {
  /** Successful results returned by `verifyModelAttestation`. */
  readonly attestations: readonly VerifiedModelAttestation[];
  readonly signature: CompletionSignatureReference;
};

/** @deprecated Use `FindModelAttestationsForSignatureParams` for signer groups. */
export type FindModelAttestationForSignatureParams =
  FindModelAttestationsForSignatureParams;

export type FetchGatewayAttestationParams = {
  readonly signingAlgo?: SigningIdentity['signingAlgo'];
  /**
   * The generic client cannot observe the TLS peer certificate, so this may
   * only be disabled. It defaults to `false`.
   */
  readonly includeSpkiFingerprint?: false;
};

/** Gateway-attestation options supported by the Node-specific client. */
export type NodeFetchGatewayAttestationParams = {
  readonly signingAlgo?: SigningIdentity['signingAlgo'];
  /**
   * Request a TLS SPKI fingerprint in the Gateway attestation. Defaults to
   * `true`; the Node client captures the matching peer fingerprint.
   */
  readonly includeSpkiFingerprint?: boolean;
};

export type FetchCompletionSignatureParams = {
  readonly completionId: string;
  readonly signingAlgo?: SigningIdentity['signingAlgo'];
};
export type CloudApiModelAttestation = v.InferOutput<
  typeof CloudApiModelAttestationSchema
>;
export type CloudApiGatewayAttestation = v.InferOutput<
  typeof CloudApiGatewayAttestationSchema
>;
export type CloudApiCompletionSignatureResult = v.InferOutput<
  typeof CloudApiCompletionSignatureResultSchema
>;

export type FetchedGatewayAttestation = {
  readonly attestation: GatewayAttestation;
  readonly clientBinding: GatewayClientBinding;
};
export type FetchedModelAttestations = {
  readonly attestations: readonly ModelAttestation[];
  /** Client values associated with this model-attestation request. */
  readonly clientBinding: ModelClientBinding;
};
