import type * as v from 'valibot';
import type {
  CloudApiCompletionSignatureResultSchema,
  CloudApiGatewayAttestationSchema,
  CloudApiModelAttestationSchema,
  DecimalPriceSchema,
  ModelArchitectureSchema,
  ModelAttestationCapabilitiesResponseSchema,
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
import type { SigningAlgo } from './attestation-common';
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
export type CloudApiOptions = {
  /** Extra attempts per Cloud API request on transient failures. Defaults to zero. */
  readonly maxRetries?: number;
  readonly baseUrl?: string;
  readonly apiKey?: string;
  /** Additional request headers, subject to the authentication rules above. */
  readonly headers?: HeadersInit;
  /**
   * Transport for model queries, reports, inference, and signatures.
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

export type ListModelsParams = CloudApiOptions;
export type RetrieveModelParams = CloudApiOptions & { model: string };

export type ModelCatalogQuery = {
  readonly limit?: number;
  readonly offset?: number;
};

export type ModelCatalogParams = CloudApiOptions & ModelCatalogQuery;

/** Provider capabilities used to decide whether to request model attestation. */
export type ModelAttestationCapabilities = v.InferOutput<
  typeof ModelAttestationCapabilitiesResponseSchema
>['metadata'];

export type ModelAttestationsQuery = {
  readonly keyMode?: 'ephemeral';
  readonly model: string;
  readonly signingAlgo?: SigningAlgo;
  readonly signingAddress?: string;
};

export type FetchModelAttestationsParams = CloudApiOptions &
  ModelAttestationsQuery;

export type FindModelAttestationsForSignatureParams = {
  /** Successful results returned by `verifyModelAttestation`. */
  readonly attestations: readonly VerifiedModelAttestation[];
  readonly signature: CompletionSignatureReference;
};

export type GatewayAttestationQuery<IncludeSpki extends boolean = boolean> = {
  readonly signingAlgo?: SigningAlgo;
  readonly includeSpkiFingerprint?: IncludeSpki;
};

export type GatewayRequestOptions = Pick<
  CloudApiOptions,
  'baseUrl' | 'headers' | 'maxRetries'
>;

export type CompletionSignatureQuery = {
  readonly completionId: string;
  readonly signingAlgo?: SigningAlgo;
};

export type FetchCompletionSignatureParams = CloudApiOptions &
  CompletionSignatureQuery;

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
