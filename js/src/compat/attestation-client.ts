import {
  type GatewayAttestationHttpResponse,
  getGatewayAttestation,
  getModelAttestations,
  requestGatewayAttestation,
} from '../cloud-api/attestation';
import {
  type CloudApiConnection,
  resolveCloudApiOptions,
} from '../cloud-api/connection';
import { getModelAttestationCapabilities } from '../cloud-api/metadata';
import { getCompletionSignature } from '../cloud-api/signature';
import type {
  CloudApiOptions,
  CompletionSignatureQuery,
  GatewayAttestationQuery,
  ModelAttestationsQuery,
  ModelAttestationCapabilities,
} from '../types/cloud-api';

/** @deprecated Pass request settings directly to the standalone functions. */
export type AttestationClientOptions = CloudApiOptions;

/** @deprecated Use ModelAttestationCapabilities. */
export type ModelMetadata = ModelAttestationCapabilities;

type ResolvedGatewayQuery = GatewayAttestationQuery & {
  includeSpkiFingerprint: boolean;
};

// Preserve the subclass hooks of the original client only at this entry point.
export abstract class AttestationClientBase {
  readonly #cloud: CloudApiConnection;
  readonly #apiFetch: CloudApiConnection['fetch'];

  constructor(options: AttestationClientOptions = {}) {
    this.#cloud = resolveCloudApiOptions(options);
    this.#apiFetch = this.#cloud.fetch;
    this.#cloud.fetch = (request) => this.requestCloudApi(request);
  }

  /** @deprecated Use verifyDeployment to check model capabilities automatically. */
  fetchModelMetadata(model: string): Promise<ModelAttestationCapabilities> {
    return getModelAttestationCapabilities(this.#cloud, model);
  }

  fetchModelAttestations(query: ModelAttestationsQuery) {
    return getModelAttestations(this.#cloud, query);
  }

  fetchCompletionSignature(query: CompletionSignatureQuery) {
    return getCompletionSignature(this.#cloud, query);
  }

  protected async fetchGatewayAttestationWithOptions(
    query: ResolvedGatewayQuery,
  ) {
    return getGatewayAttestation(this.#cloud, query, (request, capture) =>
      this.requestGatewayAttestation(request, capture),
    );
  }

  protected requestGatewayAttestation(
    request: Request,
    _capturePeerSpkiFingerprint: boolean,
  ): Promise<GatewayAttestationHttpResponse> {
    return requestGatewayAttestation(request);
  }

  protected async requestCloudApi(request: Request): Promise<Response> {
    const send = this.#apiFetch ?? globalThis.fetch;
    return send(request);
  }
}
