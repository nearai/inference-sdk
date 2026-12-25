import {
  decodeCompletionSignature,
  decodeGatewayAttestationReport,
  decodeModelAttestationReport,
  decodeModelCatalog,
  decodeModelCatalogEntry,
  decodeModelList,
  decodeModelMetadata,
} from '../boundaries/cloud-api';
import type { SigningIdentity } from '../types/attestation-common';
import type {
  CompletionSignature,
  CompletionSignatureReference,
} from '../types/chat';
import type {
  AttestationClientOptions,
  FetchCompletionSignatureParams,
  FetchedGatewayAttestation,
  FetchedModelAttestations,
  FetchGatewayAttestationParams,
  FetchModelAttestationsParams,
  FindModelAttestationForSignatureParams,
  FindModelAttestationsForSignatureParams,
  ModelCatalog,
  ModelCatalogEntry,
  ModelCatalogParams,
  ModelList,
  ModelMetadata,
} from '../types/cloud-api';
import type { VerifiedModelAttestation } from '../types/verification';
import { generateNonce, hexToBuffer } from '../utils/common';
import {
  ApiError,
  type ApiFailure,
  isVerificationError,
} from '../utils/errors';

/** Set this on completion requests to reject model aliases before dispatch. */
export const NO_ALIASING_HEADER = 'x-no-aliasing';

/** Default production endpoint used when a helper does not select another one. */
export const DEFAULT_NEAR_AI_CLOUD_BASE_URL = 'https://cloud-api.near.ai/v1';

type ApiResource = Extract<
  ApiFailure,
  { code: 'api.transport_failed' }
>['details']['resource'];
type AttestationResource = 'model_attestation' | 'gateway_attestation';
type GetCloudApiJsonParams = {
  readonly url: URL;
  readonly resource: ApiResource;
  readonly extraHeaders?: HeadersInit;
};
type GetGatewayAttestationJsonParams = {
  readonly url: URL;
  readonly capturePeerSpkiFingerprint: boolean;
};
type FetchGatewayAttestationRequestParams = {
  readonly signingAlgo?: SigningIdentity['signingAlgo'];
  readonly includeSpkiFingerprint: boolean;
};
type GatewayAttestationJson = {
  readonly json: unknown;
  readonly peerSpkiFingerprint?: string;
};

/** Internal response shape used by the Node client to attach its TLS peer. */
export type GatewayAttestationHttpResponse = {
  readonly response: Response;
  readonly peerSpkiFingerprint?: string;
};

type CreateCloudApiRequestParams = {
  readonly url: URL;
  readonly extraHeaders?: HeadersInit;
  readonly authenticate?: boolean;
};
type MergeCloudApiRequestHeadersParams = {
  readonly configuration: CloudApiRequestConfiguration;
  readonly requestHeaders?: HeadersInit;
  readonly authenticate?: boolean;
};
type ReadCloudApiJsonParams = {
  readonly response: Response;
  readonly resource: ApiResource;
};
type ValidateApiSigningAddressParams = {
  readonly signingAddress: string;
  readonly signingAlgo?: SigningIdentity['signingAlgo'];
  readonly field: string;
};

/** Internal static request configuration shared by evidence and Chat clients. */
export type CloudApiRequestConfiguration = {
  readonly apiKey?: string;
  readonly defaultHeaders: Headers;
};

/** Read the static headers used for every SDK request. */
export function createCloudApiRequestConfiguration(
  options: Pick<AttestationClientOptions, 'apiKey' | 'headers'>,
): CloudApiRequestConfiguration {
  try {
    return {
      apiKey: options.apiKey,
      defaultHeaders: new Headers(options.headers),
    };
  } catch (cause) {
    throw invalidHeaderInput('headers', cause);
  }
}

/** Merge request headers while preserving explicitly configured authentication. */
export function mergeCloudApiRequestHeaders({
  configuration,
  requestHeaders,
  authenticate = true,
}: MergeCloudApiRequestHeadersParams): Headers {
  const headers = new Headers(configuration.defaultHeaders);
  try {
    if (requestHeaders !== undefined) {
      for (const [name, value] of new Headers(requestHeaders)) {
        headers.set(name, value);
      }
    }
  } catch (cause) {
    throw invalidHeaderInput('headers', cause);
  }
  if (!authenticate) {
    for (const name of ['authorization', 'api-key', 'x-api-key']) {
      headers.delete(name);
    }
    return headers;
  }
  try {
    const authorization =
      configuration.apiKey === undefined
        ? configuration.defaultHeaders.get('authorization')
        : `Bearer ${configuration.apiKey}`;
    if (authorization !== null) {
      headers.set('authorization', authorization);
    } else {
      headers.delete('authorization');
    }
    return headers;
  } catch (cause) {
    throw invalidHeaderInput(
      configuration.apiKey === undefined ? 'headers' : 'apiKey',
      cause,
    );
  }
}

export function validateModelPathSegment(model: string): void {
  // URL construction normalizes these IDs instead of keeping a model segment.
  if (model === '.' || model === '..') {
    throw new ApiError({
      code: 'api.invalid_input',
      details: {
        field: 'model',
        reason: 'unsupported_value',
        expected: 'a model ID other than "." or ".."',
        actual: model,
      },
    });
  }
}

// Expose model discovery through InferenceClient.models only.
export const gatewayModels = Symbol('gatewayModels');

/**
 * Shared Cloud API client implementation. Runtime-specific clients expose
 * their own Gateway-attestation options while sharing model and signature
 * requests.
 */
export class CloudApiClient {
  private readonly baseUrl: string;
  private readonly requestConfiguration: CloudApiRequestConfiguration;
  private readonly apiFetch: typeof globalThis.fetch | undefined;

  constructor(options: AttestationClientOptions = {}) {
    this.requestConfiguration = createCloudApiRequestConfiguration(options);
    this.baseUrl = resolveCloudApiBaseUrl(options.baseUrl);
    this.apiFetch = options.fetch;
  }

  readonly [gatewayModels] = {
    list: async (): Promise<ModelList> => {
      const json = await this.getCloudApiJson({
        url: new URL('models', this.baseUrl),
        resource: 'model_metadata',
      });
      return decodeModelList(json);
    },
    listCatalog: async ({
      limit,
      offset,
    }: ModelCatalogParams = {}): Promise<ModelCatalog> => {
      const url = new URL('model/list', this.baseUrl);
      if (limit !== undefined) url.searchParams.set('limit', String(limit));
      if (offset !== undefined) url.searchParams.set('offset', String(offset));
      return decodeModelCatalog(
        await this.getCloudApiJson({ url, resource: 'model_metadata' }),
      );
    },
    retrieve: async (model: string): Promise<ModelCatalogEntry> => {
      if (model === '') {
        throw new ApiError({
          code: 'api.invalid_input',
          details: { field: 'model', reason: 'missing_model' },
        });
      }
      return decodeModelCatalogEntry(await this.getModelJson(model));
    },
  };

  private getModelJson(model: string): Promise<unknown> {
    validateModelPathSegment(model);
    const url = new URL(`model/${encodeURIComponent(model)}`, this.baseUrl);
    return this.getCloudApiJson({ url, resource: 'model_metadata' });
  }

  /** Read the Gateway catalog's provider and capability; this does not verify a model. */
  async fetchModelMetadata(model: string): Promise<ModelMetadata> {
    return decodeModelMetadata(await this.getModelJson(model));
  }

  /**
   * Fetch NEAR model attestation candidates with a fresh client nonce.
   * Optionally narrow the report to a signing algorithm and signing address.
   * Every returned candidate is bound to the same fresh client nonce.
   */
  async fetchModelAttestations({
    model,
    signingAlgo,
    signingAddress,
    keyMode,
  }: FetchModelAttestationsParams): Promise<FetchedModelAttestations> {
    if (keyMode !== undefined && keyMode !== 'ephemeral') {
      throw new ApiError({
        code: 'api.invalid_input',
        details: {
          field: 'keyMode',
          reason: 'unsupported_value',
          expected: 'ephemeral',
          actual: String(keyMode),
        },
      });
    }
    if (signingAlgo === 'ml-dsa-65' || signingAlgo === 'ml-dsa-87')
      keyMode = 'ephemeral';
    if (keyMode === 'ephemeral') signingAlgo ??= 'ed25519';

    if (signingAddress !== undefined) {
      validateApiSigningAddress({
        signingAddress,
        signingAlgo,
        field: 'signingAddress',
      });
    }
    const clientNonce = generateNonce();
    const url = new URL('attestation/report', this.baseUrl);
    url.searchParams.set('model', model);
    url.searchParams.set('provider', 'near');
    url.searchParams.set('nonce', clientNonce);
    url.searchParams.set('include_tls_fingerprint', 'false');
    if (keyMode === 'ephemeral') url.searchParams.set('key_mode', keyMode);
    if (signingAlgo !== undefined) {
      url.searchParams.set('signing_algo', signingAlgo);
    }
    if (signingAddress !== undefined) {
      url.searchParams.set('signing_address', signingAddress);
    }

    const attestations = decodeModelAttestationReport(
      await this.getCloudApiJson({
        url,
        resource: 'model_attestation',
        extraHeaders: { [NO_ALIASING_HEADER]: 'true' },
      }),
      keyMode === 'ephemeral',
    );
    for (const attestation of keyMode === 'ephemeral' ? [] : attestations) {
      requireMatchingApiNonce({
        reportedNonce: attestation.nonce,
        requestedNonce: clientNonce,
        resource: 'model_attestation',
      });
    }
    return {
      attestations,
      clientBinding: {
        nonce: clientNonce,
        ...(keyMode === 'ephemeral'
          ? {
              ephemeralModel: model,
              ephemeralSigningAlgo: signingAlgo ?? 'ed25519',
            }
          : {}),
      },
    };
  }

  /**
   * Fetch standalone Gateway evidence. A returned SPKI fingerprint selects
   * the TLS-bound quote layout during `verifyGatewayAttestation`.
   */
  protected async fetchGatewayAttestationWithOptions({
    signingAlgo,
    includeSpkiFingerprint,
  }: FetchGatewayAttestationRequestParams): Promise<FetchedGatewayAttestation> {
    const clientNonce = generateNonce();
    const url = new URL('attestation/report', this.baseUrl);
    url.searchParams.set('nonce', clientNonce);
    if (signingAlgo !== undefined) {
      url.searchParams.set('signing_algo', signingAlgo);
    }
    url.searchParams.set(
      'include_tls_fingerprint',
      String(includeSpkiFingerprint),
    );
    const result = await this.getGatewayAttestationJson({
      url,
      capturePeerSpkiFingerprint: includeSpkiFingerprint,
    });
    const attestation = decodeGatewayAttestationReport(result.json);
    const responseIncludesSpkiFingerprint =
      attestation.spkiFingerprint !== undefined;
    if (responseIncludesSpkiFingerprint !== includeSpkiFingerprint) {
      throw new ApiError({
        code: 'api.invalid_response',
        details: {
          path: 'gateway_attestation.tls_cert_fingerprint',
          expected: includeSpkiFingerprint ? 'present' : 'missing',
          actual: responseIncludesSpkiFingerprint ? 'present' : 'missing',
        },
      });
    }
    requireMatchingApiNonce({
      reportedNonce: attestation.nonce,
      requestedNonce: clientNonce,
      resource: 'gateway_attestation',
    });
    return {
      attestation,
      clientBinding: {
        nonce: clientNonce,
        ...(result.peerSpkiFingerprint === undefined
          ? {}
          : { spkiFingerprint: result.peerSpkiFingerprint }),
      },
    };
  }

  /**
   * Fetch one completion signature using this client's configured credentials.
   * Workspace-scoped lookup requires the completion's organization and workspace.
   * A retryable 404 can also mean inaccessible or unowned historical data; this
   * method does not retry or change credentials. Bound any application retries.
   */
  async fetchCompletionSignature({
    completionId,
    signingAlgo,
  }: FetchCompletionSignatureParams): Promise<CompletionSignature> {
    const url = new URL(
      `signature/${encodeURIComponent(completionId)}`,
      this.baseUrl,
    );
    if (signingAlgo !== undefined) {
      url.searchParams.set('signing_algo', signingAlgo);
    }
    return decodeCompletionSignature(
      await this.getCloudApiJson({
        url,
        resource: 'completion_signature',
      }),
    );
  }

  /**
   * Node overrides this to capture the TLS peer certificate for the exact
   * Gateway attestation request. Browser clients use standard Fetch.
   */
  protected async requestGatewayAttestation(
    request: Request,
    _capturePeerSpkiFingerprint: boolean,
  ): Promise<GatewayAttestationHttpResponse> {
    return { response: await fetch(request) };
  }

  /** Override this in a runtime-specific client to control ordinary API requests. */
  protected async requestCloudApi(request: Request): Promise<Response> {
    const fetch = this.apiFetch ?? globalThis.fetch;
    return fetch(request);
  }

  private async getCloudApiJson({
    url,
    resource,
    extraHeaders = {},
  }: GetCloudApiJsonParams): Promise<unknown> {
    const request = this.createCloudApiRequest({
      url,
      extraHeaders,
    });
    if (
      resource === 'model_metadata' &&
      this.requestConfiguration.apiKey !== undefined
    ) {
      request.headers.delete('api-key');
    }
    let response: Response;
    try {
      response = await this.requestCloudApi(request);
    } catch (cause) {
      if (isVerificationError(cause)) {
        throw cause;
      }
      throw new ApiError(
        {
          code: 'api.transport_failed',
          details: { resource, reason: 'request' },
          retryable: true,
        },
        { cause },
      );
    }

    return readCloudApiJson({ response, resource });
  }

  private async getGatewayAttestationJson({
    url,
    capturePeerSpkiFingerprint,
  }: GetGatewayAttestationJsonParams): Promise<GatewayAttestationJson> {
    const request = this.createCloudApiRequest({ url, authenticate: false });
    let result: GatewayAttestationHttpResponse;
    try {
      result = await this.requestGatewayAttestation(
        request,
        capturePeerSpkiFingerprint,
      );
    } catch (cause) {
      throw new ApiError(
        {
          code: 'api.transport_failed',
          details: { resource: 'gateway_attestation', reason: 'request' },
          retryable: true,
        },
        { cause },
      );
    }

    return {
      json: await readCloudApiJson({
        response: result.response,
        resource: 'gateway_attestation',
      }),
      peerSpkiFingerprint: result.peerSpkiFingerprint,
    };
  }

  private createCloudApiRequest({
    url,
    extraHeaders = {},
    authenticate = true,
  }: CreateCloudApiRequestParams): Request {
    return new Request(url, {
      headers: mergeCloudApiRequestHeaders({
        configuration: this.requestConfiguration,
        requestHeaders: extraHeaders,
        authenticate,
      }),
      redirect: 'error',
    });
  }
}

function invalidHeaderInput(
  field: 'apiKey' | 'headers',
  cause: unknown,
): ApiError {
  return new ApiError(
    {
      code: 'api.invalid_input',
      details: {
        field,
        reason: 'invalid_header_value',
        expected: 'an HTTP header value',
      },
    },
    { cause },
  );
}

/**
 * Generic client for fetching attestation evidence and completion signatures
 * from NEAR AI Cloud. It owns the Cloud API configuration; verification
 * functions remain standalone.
 *
 * Standard Fetch does not expose the TLS peer certificate. Gateway evidence
 * therefore defaults to the signer-and-nonce quote layout in this client.
 */
export class AttestationClient extends CloudApiClient {
  async fetchGatewayAttestation({
    signingAlgo,
    includeSpkiFingerprint = false,
  }: FetchGatewayAttestationParams = {}): Promise<FetchedGatewayAttestation> {
    return this.fetchGatewayAttestationWithOptions({
      signingAlgo,
      includeSpkiFingerprint,
    });
  }
}

/** Whether NEAR model attestation reports are expected for this catalog entry. */
export function supportsNearModelAttestation(metadata: ModelMetadata): boolean {
  return metadata.providerType === 'vllm' && metadata.attestationSupported;
}

async function readCloudApiJson({
  response,
  resource,
}: ReadCloudApiJsonParams): Promise<unknown> {
  let body: string;
  try {
    body = await response.text();
  } catch (cause) {
    throw new ApiError(
      {
        code: 'api.transport_failed',
        details: { resource, reason: 'response_body' },
        retryable: true,
      },
      { cause },
    );
  }
  if (!response.ok) {
    throw new ApiError({
      code: 'api.http_status',
      details: { resource, status: response.status },
      retryable: isRetryableHttpStatus(response.status, resource),
    });
  }
  try {
    return JSON.parse(body);
  } catch (cause) {
    throw new ApiError(
      {
        code: 'api.invalid_json',
        details: { resource },
      },
      { cause },
    );
  }
}

/**
 * Return every verified report matching a provider_tee signature's signer.
 * Use `verifyModelResponse` to verify the response signature.
 */
export function findModelAttestationsForSignature(
  params: FindModelAttestationsForSignatureParams,
): readonly VerifiedModelAttestation[] {
  return matchingModelAttestations(params);
}

function matchingModelAttestations({
  attestations,
  signature,
}: FindModelAttestationsForSignatureParams): readonly VerifiedModelAttestation[] {
  const signer = requireProviderSignature(signature);
  const signerAddress = validateApiSigningAddress({
    signingAddress: signer.signingAddress,
    signingAlgo: signer.signingAlgo,
    field: 'signature.signer.signingAddress',
  });
  const matches: VerifiedModelAttestation[] = [];
  for (const [index, attestation] of attestations.entries()) {
    const candidateSigner = attestation.signer;
    if (
      candidateSigner.signingAlgo === signer.signingAlgo &&
      validateApiSigningAddress({
        signingAddress: candidateSigner.signingAddress,
        signingAlgo: candidateSigner.signingAlgo,
        field: `attestations[${index}].signer.signingAddress`,
      }).equals(signerAddress)
    ) {
      matches.push(attestation);
    }
  }

  if (matches.length === 0) {
    throw new ApiError({
      code: 'api.model_attestation_signer_not_found',
    });
  }
  return matches;
}

/**
 * Return the first verified report matching the response signer.
 * @deprecated Use `findModelAttestationsForSignature` to retain the signer group.
 */
export function findModelAttestationForSignature(
  params: FindModelAttestationForSignatureParams,
): VerifiedModelAttestation {
  return matchingModelAttestations(params)[0];
}

function requireProviderSignature(
  signature: CompletionSignatureReference,
): SigningIdentity {
  if (signature.kind !== 'provider_tee') {
    throw new ApiError({
      code: 'api.invalid_input',
      details: {
        field: 'signature.kind',
        reason: 'unsupported_value',
        expected: 'provider_tee',
        actual: signature.kind,
      },
    });
  }
  return signature.signer;
}

function validateApiSigningAddress({
  signingAddress,
  signingAlgo,
  field,
}: ValidateApiSigningAddressParams): ReturnType<typeof hexToBuffer> {
  let address: ReturnType<typeof hexToBuffer>;
  try {
    address = hexToBuffer(signingAddress);
  } catch (cause) {
    throw new ApiError(
      {
        code: 'api.invalid_input',
        details: {
          field,
          reason: 'invalid_hex',
          expected: 'a hexadecimal signing address',
        },
      },
      { cause },
    );
  }
  const allowedLengths =
    signingAlgo === undefined
      ? [20, 32]
      : [signingAlgo === 'ecdsa' ? 20 : signingAlgo === 'ed25519' ? 32 : 64];
  if (!allowedLengths.includes(address.length)) {
    const expected =
      allowedLengths.length === 1
        ? `${allowedLengths[0]}-byte hexadecimal signing address`
        : '20- or 32-byte hexadecimal signing address';
    throw new ApiError({
      code: 'api.invalid_input',
      details: {
        field,
        reason: 'wrong_length',
        expected,
        actual: `${address.length} bytes`,
      },
    });
  }
  return address;
}

export function resolveCloudApiBaseUrl(
  baseUrl = DEFAULT_NEAR_AI_CLOUD_BASE_URL,
): string {
  let resolvedBaseUrl: URL;
  try {
    resolvedBaseUrl = new URL(baseUrl);
  } catch {
    throw invalidBaseUrl();
  }
  if (
    (resolvedBaseUrl.protocol !== 'http:' &&
      resolvedBaseUrl.protocol !== 'https:') ||
    resolvedBaseUrl.hostname === '' ||
    resolvedBaseUrl.search !== '' ||
    resolvedBaseUrl.hash !== ''
  ) {
    throw invalidBaseUrl();
  }
  if (!resolvedBaseUrl.pathname.endsWith('/')) {
    resolvedBaseUrl.pathname = `${resolvedBaseUrl.pathname}/`;
  }
  return resolvedBaseUrl.toString();
}

function invalidBaseUrl(): ApiError {
  return new ApiError({
    code: 'api.invalid_input',
    details: {
      field: 'baseUrl',
      reason: 'invalid_url',
      expected: 'an absolute HTTP(S) URL without a query or fragment',
    },
  });
}

function isRetryableHttpStatus(status: number, resource: ApiResource): boolean {
  return (
    (resource === 'completion_signature' && status === 404) ||
    status === 408 ||
    status === 425 ||
    status === 429 ||
    status >= 500
  );
}

type RequireMatchingApiNonceParams = {
  readonly reportedNonce: string;
  readonly requestedNonce: string;
  readonly resource: AttestationResource;
};

/** Reject a response that does not echo the nonce sent in its request. */
function requireMatchingApiNonce({
  reportedNonce,
  requestedNonce,
  resource,
}: RequireMatchingApiNonceParams): void {
  if (
    decodeApiNonce(reportedNonce, `${resource}.request_nonce`).equals(
      decodeApiNonce(requestedNonce, 'nonce'),
    )
  ) {
    return;
  }
  throw new ApiError({
    code: 'api.nonce_mismatch',
    details: { resource },
  });
}

function decodeApiNonce(
  value: string,
  path: string,
): ReturnType<typeof hexToBuffer> {
  try {
    return hexToBuffer(value);
  } catch (cause) {
    throw new ApiError(
      {
        code: 'api.invalid_response',
        details: {
          path,
          expected: 'a hexadecimal nonce',
          actual: 'invalid',
        },
      },
      { cause },
    );
  }
}
