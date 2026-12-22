import * as ant from '@anthropic-ai/sdk';
import * as typesafe from '@typesafe-ai/sdk';
import * as openai from 'openai';
import * as v from 'valibot';
import { CompletionResponseIdSchema } from '../schemas';
import type {
  ClassicalSigningAlgo,
  SigningIdentity,
} from '../types/attestation-common';
import type { CompletionSignature } from '../types/chat';
import type {
  FetchCompletionSignatureParams,
  FetchedGatewayAttestation,
  FetchedModelAttestations,
  FetchModelAttestationsParams,
  ModelMetadata,
} from '../types/cloud-api';
import type {
  E2eeModelKey,
  E2eeV4EndpointPath,
  PreparedE2eeChatRequest,
} from '../types/e2ee';
import type {
  AttestationVerificationResult,
  InferenceChat,
  InferenceChatCompletions,
  InferenceClientCommonOptions,
  InferenceClientOptions,
  InferenceEncryptionOptions,
  InferenceMessages,
  InferenceResponses,
  NodeInferenceClientOptions,
  VerifiedCompletionResult,
  VerifyOptions,
} from '../types/inference-client';
import type { InferenceSystemOne } from '../types/legacy-systemone';
import type { OhttpAttestation } from '../types/ohttp';
import type { Awaitable } from '../types/shared';
import type {
  SystemOneDecision,
  SystemOneParams,
  SystemOneRequestOptions,
} from '../types/systemone';
import type {
  ModelAttestationVerifiers,
  VerifiedModelAttestation,
} from '../types/verification';
import {
  ApiError,
  isApiError,
  isVerificationError,
  VerificationError,
} from '../utils/errors';
import {
  drainSseRecords,
  getSseEvent,
  getSseRecordData,
  takeCompleteSseRecords,
} from '../utils/sse';
import { verifyGatewayAttestation } from './attestation-gateway';
import { verifyModelAttestation } from './attestation-model';
import { verifyGatewayResponse, verifyModelResponse } from './chat';
import type { CloudApiRequestConfiguration } from './cloud-api';
import {
  AttestationClient,
  CloudApiClient,
  createCloudApiRequestConfiguration,
  findModelAttestationsForSignature,
  mergeCloudApiRequestHeaders,
  NO_ALIASING_HEADER,
  resolveCloudApiBaseUrl,
  supportsNearModelAttestation,
  validateModelPathSegment,
} from './cloud-api';
import {
  decodeChatRequest,
  isServerSentEventResponse,
  prepareDecodedChatRequest,
  removeE2eeHeaders,
  removeTransformedBodyHeaders,
} from './e2ee-request';
import { createSystemOne } from './legacy-systemone';
import {
  type GoldenMeasurementsVerifier,
  runGoldenPreflight,
} from './golden-measurements';
import { verifyOhttpKeyConfig } from './ohttp-attestation';
import { createOhttpFetch } from './ohttp-fetch';
import { exchange, type PQRequestOptions } from './pq-e2ee-v4';
import {
  dispatch,
  type NativeAttempt,
  nativeResponse,
  retryCount,
  retryInference,
} from './retry';
import { captureSystemOne } from './systemone';

// OpenAI's client requires an API key even when a compatible aggregator uses
// another authentication header. `createOpenAiDefaultHeaders` removes this
// placeholder before the secure transport receives the request.
const OPENAI_WRAPPER_API_KEY = '@nearai/inference-sdk-internal';
const DEFAULT_CACHE_TIME_TO_LIVE_MS = 60 * 60 * 1000;

export type InferenceSession<
  VerificationResult,
  AttestationResult = unknown,
> = {
  readonly attestationResult: AttestationResult;
  /** Verified NEAR key for routing and encryption. Absent in Gateway-only sessions. */
  readonly modelKey?: E2eeModelKey;
  readonly nextCandidate?: () =>
    | InferenceSession<VerificationResult, AttestationResult>
    | undefined;
  readonly transport: InferenceSessionTransport;
  readonly verifyResponse: (
    params: VerifySessionResponseParams,
  ) => Awaitable<VerificationResult>;
};

export type VerifySessionResponseParams = {
  readonly id: string;
  readonly requestBody: Uint8Array;
  readonly responseBody: Uint8Array;
  readonly signature: CompletionSignature;
};

export type InferenceSessionTransport = {
  readonly fetch: typeof globalThis.fetch;
  readonly fetchCompletionSignature: (
    params: FetchCompletionSignatureParams,
  ) => Promise<CompletionSignature>;
};

export type InferenceTransportOptions = InferenceClientCommonOptions &
  InferenceEncryptionOptions & {
    goldenMeasurements?: GoldenMeasurementsVerifier;
    readonly baseUrl?: string;
    readonly apiKey?: string;
    readonly headers?: HeadersInit;
  };

type CachedVerification<VerificationResult, AttestationResult> = {
  readonly expiresAt: number;
  readonly session: InferenceSession<VerificationResult, AttestationResult>;
};

type CompletionProtocol = 'chat' | 'responses' | 'messages' | 'inference-id';

type ResponseRecord<VerificationResult> = {
  captured?: () => Promise<VerificationResult>;
  verification?: Promise<VerificationResult>;
  expiresAt?: number;
  expiry?: ReturnType<typeof setTimeout>;
};

type ParsedSecureRequest = {
  readonly decoded: Awaited<ReturnType<typeof decodeChatRequest>>;
  readonly request: Request;
  readonly protocol: CompletionProtocol;
};

type PreparePlaintextRequestParams = {
  readonly request: Request;
  readonly modelKey?: E2eeModelKey;
  readonly messages?: boolean;
};

type CapturedSecureCompletion<VerificationResult> = {
  readonly response: Response;
  readonly protocol: CompletionProtocol;
  readonly session: InferenceSession<VerificationResult>;
  readonly decryptJsonResponse:
    | PreparedE2eeChatRequest['decryptResponse']
    | undefined;
  readonly requestBody: Promise<Uint8Array>;
  readonly wire: Uint8Array[] | undefined;
};

export type VerifyCapturedResponseParams<VerificationResult> = {
  readonly id: string;
  readonly requestBody: Uint8Array;
  readonly responseBody: Promise<Uint8Array>;
  readonly session: InferenceSession<VerificationResult>;
  readonly gatewayOnly?: boolean;
};

type ClearPendingVerificationParams<VerificationResult> = {
  readonly cacheKey: string;
  readonly verification: Promise<InferenceSession<VerificationResult>>;
};

type AwaitWithAbortParams<T> = {
  readonly operation: Promise<T>;
  readonly signal: AbortSignal;
};

type CreateOpenAiClientParams = {
  readonly baseUrl: string;
  readonly fetch: typeof globalThis.fetch;
  readonly requestConfiguration: CloudApiRequestConfiguration;
};

/** Internal Gateway operations used to fetch evidence and, after verification, send inference. */
type GatewaySessionTransport = {
  readonly fetch: typeof globalThis.fetch;
  readonly fetchModelMetadata: (model: string) => Promise<ModelMetadata>;
  readonly fetchModelAttestations: (
    params: FetchModelAttestationsParams,
  ) => Promise<FetchedModelAttestations>;
  readonly fetchCompletionSignature: (
    params: FetchCompletionSignatureParams,
  ) => Promise<CompletionSignature>;
};

type VerifyModelAttestationsParams = {
  readonly model: string;
  readonly transport: GatewaySessionTransport;
  readonly signal: AbortSignal;
};

/**
 * A verified Chat Completions transport.
 *
 * Every `fetch()` call reads its model from the Chat request, then uses a
 * successfully verified session for that model when it remains
 * within the configured cache lifetime. With `e2ee: true`,
 * supported fields are encrypted to a quote-bound model key and
 * integrity-checked on the way back.
 * With E2EE disabled, Chat fields remain plaintext. Gateway clients verify
 * model evidence and route to a verified key for supported NEAR deployments;
 * Incognito models use Gateway verification only. Direct clients always
 * require model attestation.
 */
export abstract class VerifiedInferenceClientBase<
  VerificationResult,
  AttestationResult,
> {
  protected readonly maxRetries: number;
  protected readonly baseUrl: string;
  protected readonly attestationCacheTimeToLiveMs: number;
  protected readonly e2eeEnabled: boolean;
  protected readonly e2eeVersion: 3 | 4;
  protected readonly modelKeyMode?: 'ephemeral';
  private readonly responseCacheTimeToLiveMs: number;
  protected responseCacheGeneration = 0;
  private readonly pendingResponseIds = new Set<string>();
  private readonly responseRecords = new Map<
    string,
    ResponseRecord<VerificationResult>
  >();
  readonly chat: InferenceChat;
  protected readonly openai: openai.OpenAI;
  protected readonly supportsGatewayEndpoints: boolean = false;
  protected readonly signingAlgo: ClassicalSigningAlgo;
  protected gatewayAlgorithm?: 'ml-dsa-65' | 'ml-dsa-87';
  protected get receiptAlgorithm() {
    return this.gatewayAlgorithm ?? this.signingAlgo;
  }
  protected readonly ohttpEnabled: boolean;
  protected readonly golden?: GoldenMeasurementsVerifier;
  private readonly options: InferenceTransportOptions;
  protected readonly requestConfiguration: CloudApiRequestConfiguration;
  // PQ evidence is scoped to verifier identity. Keep each policy wrapper stable.
  private readonly modelVerifiers = new Map<
    string,
    {
      base: ModelAttestationVerifiers | undefined;
      policy: InferenceTransportOptions['deploymentPolicy'];
      wrapped: ModelAttestationVerifiers;
    }
  >();
  private readonly cachedVerifications = new Map<
    string,
    CachedVerification<VerificationResult, AttestationResult>
  >();
  /** Shares verification work for the same model while in progress. */
  private readonly pendingVerifications = new Map<
    string,
    Promise<InferenceSession<VerificationResult, AttestationResult>>
  >();

  protected constructor(options: InferenceTransportOptions) {
    this.maxRetries = retryCount(options.maxRetries ?? 0);
    this.baseUrl = resolveCloudApiBaseUrl(options.baseUrl);
    const configuredTtl =
      options.attestationCacheTimeToLiveMs ?? DEFAULT_CACHE_TIME_TO_LIVE_MS;
    this.attestationCacheTimeToLiveMs = configuredTtl;
    this.e2eeEnabled = options.e2ee ?? false;
    const e2eeVersion =
      options.e2eeVersion === undefined ? 4 : options.e2eeVersion;
    if (e2eeVersion !== 3 && e2eeVersion !== 4) {
      throw invalidInput({
        field: 'e2eeVersion',
        reason: 'unsupported_value',
        expected: '3 or 4',
        actual: String(e2eeVersion),
      });
    }
    this.e2eeVersion = e2eeVersion;
    this.signingAlgo = options.signingAlgo ?? 'ed25519';
    if (this.signingAlgo !== 'ecdsa' && this.signingAlgo !== 'ed25519') {
      throw invalidInput({
        field: 'signingAlgo',
        reason: 'unsupported_value',
        expected: 'ed25519 or ecdsa',
      });
    }
    this.modelKeyMode = options.modelKeyMode;
    if (
      this.modelKeyMode !== undefined &&
      (this.modelKeyMode !== 'ephemeral' ||
        !this.e2eeEnabled ||
        e2eeVersion !== 4)
    ) {
      throw invalidInput({
        field: 'modelKeyMode',
        reason: 'unsupported_value',
        expected: 'ephemeral with E2EE v4',
      });
    }
    this.ohttpEnabled = options.ohttp ?? false;
    this.golden = options.goldenMeasurements;
    this.options = options;
    this.requestConfiguration = createCloudApiRequestConfiguration(options);
    this.responseCacheTimeToLiveMs =
      options.responseCacheTimeToLiveMs ?? DEFAULT_CACHE_TIME_TO_LIVE_MS;
    for (const [field, value] of [
      ['attestationCacheTimeToLiveMs', this.attestationCacheTimeToLiveMs],
      ['responseCacheTimeToLiveMs', this.responseCacheTimeToLiveMs],
    ] as const) {
      if (!Number.isFinite(value) || value < 0) {
        throw invalidInput({
          field,
          reason: 'unsupported_value',
          expected: 'a finite non-negative duration in milliseconds',
        });
      }
    }
    this.openai = createOpenAiClient({
      baseUrl: this.baseUrl,
      fetch: (input, init) =>
        this.nativeFetch(createRequest(input, init), init),
      requestConfiguration: this.requestConfiguration,
    });
    this.chat = {
      completions: createOnly(
        this.openai.chat.completions,
        this.openai,
        this.maxRetries,
        'chat/completions',
      ),
    };
  }

  /** Verify every required report before creating a session. */
  protected abstract createVerificationState(
    model: string,
  ): Promise<InferenceSession<VerificationResult, AttestationResult>>;

  /** Base URL to pair with this client's verified `fetch` implementation. */
  getBaseUrl(): string {
    return this.baseUrl;
  }

  /** Verify the required deployment attestations before sending a prompt. */
  async verify(
    model: string,
    { forceRefresh = false }: VerifyOptions = {},
  ): Promise<AttestationResult> {
    if (this.golden) {
      const { session, summary } = await this.preflight(model, forceRefresh);
      return {
        ...structuredClone(session.attestationResult),
        goldenMeasurements: summary,
      };
    }
    const session = await this.startVerification(model, forceRefresh);
    return session.attestationResult;
  }

  /** Bind the advertised OHTTP key to the endpoint identity already verified. */
  protected getOhttpKeyConfig(
    ohttpAttestation: OhttpAttestation | undefined,
    signer: SigningIdentity,
  ): Uint8Array | undefined {
    if (!this.ohttpEnabled) return undefined;
    if (ohttpAttestation === undefined) {
      throw new VerificationError({ code: 'ohttp.attestation_required' });
    }
    return verifyOhttpKeyConfig({ ohttpAttestation, signer });
  }

  /** Inference creation uses OHTTP; evidence and signature fetches retain their transport. */
  protected createCompletionFetch(
    fetch: typeof globalThis.fetch,
    keyConfig: Uint8Array | undefined,
  ): typeof globalThis.fetch {
    return keyConfig === undefined
      ? fetch
      : createOhttpFetch({
          keyConfig,
          baseUrl: this.baseUrl,
          fetch,
          forwardedHeaders: [
            ...this.requestConfiguration.defaultHeaders.keys(),
          ],
        });
  }

  protected nativeFetch(
    request: Request,
    init?: RequestInit,
  ): Promise<Response> {
    const attempt = (init as NativeRequestInit | undefined)?.[nativeAttempt];
    const single = {
      maxRetries: 0,
      [nativeAttempt]: attempt,
      signal: init?.signal,
    };
    const send = (wire: Request) => this.fetch(wire, single);
    return attempt
      ? attempt.fetch(request, init?.signal ?? request.signal, send)
      : send(request);
  }

  protected encryptedFetch?: (
    request: Request,
    generation: number,
    count: number,
  ) => Promise<Response>;

  /** Send a POST to a supported endpoint on the configured API. */
  readonly fetch = async (
    input: RequestInfo | URL,
    init?: RequestInit & { maxRetries?: number },
  ): Promise<Response> => {
    const count = retryCount(init?.maxRetries ?? this.maxRetries);
    const request = createRequest(input, init);
    const attempt = (init as NativeRequestInit | undefined)?.[nativeAttempt];
    const generation =
      attempt?.generation(this.responseCacheGeneration) ??
      this.responseCacheGeneration;
    if (this.encryptedFetch)
      return this.encryptedFetch(request, generation, count);
    const url = new URL(request.url);
    const systemOneUrl = new URL('systemone', this.baseUrl);
    if (
      request.method === 'POST' &&
      url.origin === systemOneUrl.origin &&
      url.pathname === systemOneUrl.pathname
    ) {
      return this.sendSystemOneRequest(request, count);
    }
    const parsed = await this.parseSecureRequest(request);
    const body = count > 0 ? await parsed.request.arrayBuffer() : undefined;
    const completion = await retryInference(count, request.signal, () =>
      this.sendSecureCompletion(
        body === undefined
          ? parsed
          : { ...parsed, request: new Request(parsed.request, { body }) },
        attempt,
      ),
    );
    const requestBody = await completion.requestBody;
    if (!completion.response.ok) return completion.response;
    const register = (id: string, responseBody: Promise<Uint8Array>) =>
      this.registerResponse(
        {
          id,
          requestBody,
          responseBody,
          session: completion.session,
          gatewayOnly:
            !!this.gatewayAlgorithm || completion.protocol !== 'chat',
        },
        generation,
      );
    const decryptJson = completion.decryptJsonResponse;
    if (!decryptJson) {
      return captureCompletionResponse(
        completion.response,
        completion.protocol,
        completion.wire,
        register,
      );
    }
    const wire = new Uint8Array(await completion.response.arrayBuffer());
    const decrypted = await decryptJson(
      new Response(wire, completion.response),
    );
    let id: string;
    try {
      id = parseCompletionId(await decrypted.clone().json());
    } catch (cause) {
      throw invalidCompletionId(cause);
    }
    register(id, Promise.resolve(wire));
    return decrypted;
  };

  protected async sendSystemOneRequest(
    _request: Request,
    _maxRetries: number,
  ): Promise<Response> {
    throw invalidInput({
      field: 'request',
      reason: 'unsupported_value',
      expected: 'a POST to the configured Chat Completions endpoint',
    });
  }

  /** Verify a captured response by ID. Consume streaming responses first. */
  verifyResponse(id: string): Promise<VerificationResult> {
    const record = this.getResponseRecord(id);
    if (record?.verification !== undefined) return record.verification;
    if (record?.captured === undefined) {
      return Promise.reject(new ApiError({ code: 'api.completion_not_found' }));
    }
    record.verification = record.captured().then(
      (result) => {
        record.captured = undefined;
        // Later Golden checks reuse the session's reports. Detach the receipt once.
        return this.golden ? structuredClone(result) : result;
      },
      (cause: unknown) => {
        // Keep the captured bytes so a later call can retry a transient lookup.
        if (
          isApiError(cause) &&
          (cause.retryable ||
            cause.failure.code === 'api.completion_signature_unavailable')
        ) {
          record.verification = undefined;
        } else {
          record.captured = undefined;
        }
        throw cause;
      },
    );
    return record.verification;
  }

  /** Clear captured response verification records. */
  clearResponseCache(): void {
    this.responseCacheGeneration++;
    for (const record of this.responseRecords.values()) {
      clearTimeout(record.expiry);
    }
    this.responseRecords.clear();
    this.pendingResponseIds.clear();
  }

  /** All supported endpoints share byte retention, expiry, and verification retries. */
  protected registerResponse(
    captured: VerifyCapturedResponseParams<VerificationResult>,
    generation: number,
  ): void {
    this.retainVerification(
      captured.id,
      generation,
      captured.responseBody,
      () => this.verifyCapturedResponse(captured),
    );
  }

  protected reserveResponseId(id: string, generation: number): () => void {
    if (
      generation !== this.responseCacheGeneration ||
      !this.responseCacheTimeToLiveMs
    )
      return () => {};
    if (this.getResponseRecord(id) || this.pendingResponseIds.has(id))
      throw new ApiError({ code: 'api.duplicate_completion_id' });
    this.pendingResponseIds.add(id);
    return () => {
      if (generation === this.responseCacheGeneration)
        this.pendingResponseIds.delete(id);
    };
  }

  protected retainVerification(
    id: string,
    generation: number,
    settled: Promise<unknown>,
    verify: () => Promise<VerificationResult>,
  ): void {
    if (generation !== this.responseCacheGeneration) return;
    if (this.responseCacheTimeToLiveMs === 0) return;
    if (
      this.pendingResponseIds.has(id) ||
      this.getResponseRecord(id) !== undefined
    ) {
      throw new ApiError({ code: 'api.duplicate_completion_id' });
    }
    const record: ResponseRecord<VerificationResult> = { captured: verify };
    this.responseRecords.set(id, record);
    const expire = (): void => {
      if (this.responseRecords.get(id) !== record) return;
      const expiresAt = Date.now() + this.responseCacheTimeToLiveMs;
      record.expiresAt = expiresAt;
      const release = (): void => {
        if (this.responseRecords.get(id) !== record) return;
        const remaining = expiresAt - Date.now();
        if (remaining <= 0) {
          this.responseRecords.delete(id);
          return;
        }
        // JavaScript timers accept at most a signed 32-bit delay.
        record.expiry = setTimeout(release, Math.min(remaining, 2 ** 31 - 1));
        record.expiry.unref?.();
      };
      release();
    };
    void settled.then(expire, expire);
  }

  private getResponseRecord(
    id: string,
  ): ResponseRecord<VerificationResult> | undefined {
    const record = this.responseRecords.get(id);
    if (record?.expiresAt !== undefined && record.expiresAt <= Date.now()) {
      clearTimeout(record.expiry);
      this.responseRecords.delete(id);
      return undefined;
    }
    return record;
  }

  private async sendSecureCompletion(
    parsed: ParsedSecureRequest,
    attempt?: NativeAttempt,
  ): Promise<CapturedSecureCompletion<VerificationResult>> {
    if (parsed.request.signal.aborted) {
      throw parsed.request.signal.reason;
    }
    const session = await awaitWithAbort({
      operation: this.startVerification(parsed.decoded.body.model),
      signal: parsed.request.signal,
    });

    if (this.e2eeEnabled && session.modelKey === undefined) {
      throw new VerificationError({
        code: 'policy.model_attestation_required',
      });
    }
    const prepared =
      this.e2eeEnabled && session.modelKey !== undefined
        ? prepareDecodedChatRequest(
            {
              request: new Request(parsed.request, {
                headers: this.createCompletionHeaders(parsed.request.headers),
              }),
              modelKey: session.modelKey,
              version: this.e2eeVersion,
              ...(this.modelKeyMode === undefined
                ? {}
                : { keyMode: this.modelKeyMode }),
            },
            parsed.decoded,
          )
        : {
            request: this.preparePlaintextRequest({
              request: parsed.request,
              modelKey:
                parsed.protocol === 'messages' ? undefined : session.modelKey,
              messages: parsed.protocol === 'messages',
            }),
          };
    let decryptResponse =
      'decryptResponse' in prepared ? prepared.decryptResponse : undefined;

    const requestBody = captureRequestEntityBody(prepared.request);
    let response = await dispatch(
      session.transport.fetch,
      prepared.request,
      'completion',
      attempt,
    );
    if (
      this.modelKeyMode === 'ephemeral' &&
      [409, 429, 503].includes(response.status)
    ) {
      const rejection: unknown = await response
        .clone()
        .json()
        .catch(() => undefined);
      const code = v.safeParse(
        v.object({
          error: v.object({
            code: v.picklist([
              'stale_model_key',
              'ephemeral_replica_unavailable',
            ]),
          }),
        }),
        rejection,
      );
      const cached = this.cachedVerifications.get(parsed.decoded.body.model);
      if (code.success && cached?.session === session) {
        const next = session.nextCandidate?.();
        if (next === undefined) {
          this.cachedVerifications.delete(parsed.decoded.body.model);
        } else {
          this.cachedVerifications.set(parsed.decoded.body.model, {
            ...cached,
            session: next,
          });
        }
      }
    }

    let wire: Uint8Array[] | undefined;
    if (decryptResponse && response.ok && isServerSentEventResponse(response)) {
      const chunks: Uint8Array[] = [];
      const body = response.body?.pipeThrough(
        new TransformStream<Uint8Array, Uint8Array>({
          transform(chunk, controller) {
            chunks.push(chunk.slice());
            controller.enqueue(chunk);
          },
        }),
      );
      response = await decryptResponse(new Response(body, response));
      wire = chunks;
      decryptResponse = undefined;
    }
    return {
      response,
      protocol: parsed.protocol,
      session,
      requestBody,
      wire,
      decryptJsonResponse: decryptResponse,
    };
  }

  private async verifyCapturedResponse({
    id,
    requestBody,
    responseBody,
    session,
    gatewayOnly,
  }: VerifyCapturedResponseParams<VerificationResult>): Promise<VerificationResult> {
    const bytes = await responseBody;
    const signature = await session.transport.fetchCompletionSignature({
      completionId: id,
      signingAlgo: this.receiptAlgorithm,
    });

    if (signature.signer.signingAlgo !== this.receiptAlgorithm) {
      throw new VerificationError({ code: 'signature.signer_mismatch' });
    }
    if (gatewayOnly && signature.kind !== 'gateway') {
      throw new VerificationError({
        code: 'signature.kind_mismatch',
        details: { expected: 'gateway', actual: signature.kind },
      });
    }

    return session.verifyResponse({
      id,
      requestBody,
      responseBody: bytes,
      signature,
    });
  }

  private preflight(model: string, force: boolean) {
    if (!this.golden) throw new Error('Golden verification is disabled');
    return runGoldenPreflight(
      this.golden,
      async (refresh) => {
        const cached = this.cachedVerifications.get(model);
        const session = await this.attestation(model, refresh);
        return {
          session,
          evidence: session.attestationResult as AttestationVerificationResult,
          cached: !refresh && session === cached?.session,
        };
      },
      force,
    );
  }

  protected startVerification(model: string, forceRefresh = false) {
    if (!this.golden) return this.attestation(model, forceRefresh);
    return this.preflight(model, forceRefresh).then(({ session }) => session);
  }

  private attestation(
    model: string,
    forceRefresh = false,
  ): Promise<InferenceSession<VerificationResult, AttestationResult>> {
    if (model === '') {
      throw invalidInput({
        field: 'model',
        reason: 'missing_model',
        expected: 'a non-empty model ID',
      });
    }
    validateModelPathSegment(model);
    const cacheKey = model;
    const now = Date.now();
    this.removeExpiredVerifications(now);
    const cached = this.cachedVerifications.get(cacheKey);
    if (!forceRefresh && cached !== undefined) {
      return Promise.resolve(cached.session);
    }

    const existing = this.pendingVerifications.get(cacheKey);
    if (existing !== undefined) {
      return existing;
    }

    const verification = this.createVerificationState(model);
    this.pendingVerifications.set(cacheKey, verification);
    void verification.then(
      (session) => {
        if (this.attestationCacheTimeToLiveMs !== 0) {
          this.cachedVerifications.set(cacheKey, {
            expiresAt: Date.now() + this.attestationCacheTimeToLiveMs,
            session,
          });
        }
        this.clearPendingVerification({ cacheKey, verification });
      },
      () => this.clearPendingVerification({ cacheKey, verification }),
    );
    return verification;
  }

  private removeExpiredVerifications(now: number): void {
    for (const [cacheKey, cached] of this.cachedVerifications) {
      if (cached.expiresAt <= now) {
        this.cachedVerifications.delete(cacheKey);
      }
    }
  }

  private clearPendingVerification({
    cacheKey,
    verification,
  }: ClearPendingVerificationParams<VerificationResult>): void {
    if (this.pendingVerifications.get(cacheKey) === verification) {
      this.pendingVerifications.delete(cacheKey);
    }
  }

  protected getModelVerifiers(
    model: string,
  ): ModelAttestationVerifiers | undefined {
    const verifiers = this.options.modelVerification?.verifiers;
    const deploymentPolicy = this.options.deploymentPolicy;
    if (deploymentPolicy === undefined) {
      return verifiers;
    }
    const cached = this.modelVerifiers.get(model);
    if (
      cached &&
      cached.base === verifiers &&
      cached.policy === deploymentPolicy
    ) {
      return cached.wrapped;
    }
    const wrapped: ModelAttestationVerifiers = {
      cpu: verifiers?.cpu,
      gpu: verifiers?.gpu,
      get tdxQuote() {
        return verifiers?.tdxQuote?.bind(verifiers);
      },
      get gpuEvidence() {
        return verifiers?.gpuEvidence?.bind(verifiers);
      },
      deployment: async (deployment) => {
        await verifiers?.deployment?.(deployment);
        await deploymentPolicy({ model, deployment });
      },
    };
    if (!cached && this.modelVerifiers.size >= 32) {
      this.modelVerifiers.delete(this.modelVerifiers.keys().next().value ?? '');
    }
    this.modelVerifiers.set(model, {
      base: verifiers,
      policy: deploymentPolicy,
      wrapped,
    });
    return wrapped;
  }

  private async parseSecureRequest(
    request: Request,
  ): Promise<ParsedSecureRequest> {
    const protocol = this.requireSupportedEndpoint(request);
    const decoded = await decodeChatRequest(
      { request },
      this.e2eeEnabled && this.e2eeVersion === 4,
    );
    return { decoded, request, protocol };
  }

  private requireSupportedEndpoint(request: Request): CompletionProtocol {
    const url = new URL(request.url);
    const baseUrl = new URL(this.baseUrl);
    if (this.gatewayAlgorithm && url.search)
      throw invalidInput({
        field: 'request',
        reason: 'unsupported_value',
        expected: 'an inference URL without query parameters',
      });
    if (
      this.gatewayAlgorithm &&
      request.method === 'POST' &&
      url.origin === baseUrl.origin
    ) {
      if (
        ['embeddings', 'rerank', 'score', 'images/generations'].some(
          (path) => url.pathname === new URL(path, baseUrl).pathname,
        )
      )
        return 'inference-id';
      if (url.pathname === new URL('completions', baseUrl).pathname)
        return 'chat';
    }
    const chatPath = new URL('chat/completions', this.baseUrl).pathname;
    const responses =
      url.pathname === new URL('responses', this.baseUrl).pathname;
    const messages =
      url.pathname === new URL('messages', this.baseUrl).pathname;
    if (
      request.method !== 'POST' ||
      url.origin !== baseUrl.origin ||
      (url.pathname !== chatPath &&
        !((responses || messages) && this.supportsGatewayEndpoints))
    ) {
      throw invalidInput({
        field: 'request',
        reason: 'unsupported_value',
        expected: 'a POST to a supported inference creation endpoint',
        actual: `${request.method} ${url.pathname}`,
      });
    }
    if ((responses || messages) && this.e2eeEnabled) {
      throw invalidInput({
        field: 'e2ee',
        reason: 'unsupported_value',
        expected: 'field-level E2EE disabled for Responses and Messages',
      });
    }
    return messages ? 'messages' : responses ? 'responses' : 'chat';
  }

  private preparePlaintextRequest({
    request,
    modelKey,
    messages,
  }: PreparePlaintextRequestParams): Request {
    const headers = this.createCompletionHeaders(request.headers);
    headers.set(NO_ALIASING_HEADER, 'true');
    removeE2eeHeaders(headers);
    if (messages) {
      // External Anthropic clients may supply their own key. All inference and
      // evidence requests must use this client's configured authentication.
      const apiKey = this.requestConfiguration.defaultHeaders.get('x-api-key');
      if (apiKey === null) headers.delete('x-api-key');
      else headers.set('x-api-key', apiKey);
      if (!headers.has('anthropic-version')) {
        headers.set('anthropic-version', '2023-06-01');
      }
    }
    if (this.gatewayAlgorithm) {
      headers.set('x-signing-algo', this.gatewayAlgorithm);
    } else if (modelKey !== undefined) {
      // Route to the verified model without changing the request body.
      headers.set('x-model-pub-key', modelKey.publicKey);
    }
    return new Request(request, { headers });
  }

  protected createCompletionHeaders(requestHeaders: HeadersInit): Headers {
    return mergeCloudApiRequestHeaders({
      configuration: this.requestConfiguration,
      requestHeaders,
    });
  }
}

type ModelGatewaySession = {
  gatewayAttestation: AttestationVerificationResult['gateway'];
  fetch: typeof globalThis.fetch;
  expiresAt: number;
};

/** Gateway-specific preflight layered over the shared Chat/E2EE transport. */
export abstract class InferenceClientBase extends VerifiedInferenceClientBase<
  VerifiedCompletionResult,
  AttestationVerificationResult
> {
  private readonly encryptedSigningAlgorithm?: PQRequestOptions['algorithm'];

  private async checkModelMeasurements(
    gateway: AttestationVerificationResult['gateway'],
    model: AttestationVerificationResult['models'][number],
    force: boolean,
  ) {
    if (!this.golden) return;
    const { summary } = await runGoldenPreflight(
      this.golden,
      async () => ({
        evidence: { gateway, models: [model] },
        session: undefined,
        cached: false,
      }),
      force,
    );
    return summary;
  }

  private modelGateway?: ModelGatewaySession;
  private pendingGateway?: Promise<ModelGatewaySession>;

  private async openModelGateway(): Promise<ModelGatewaySession> {
    const { gateway, gatewayAttestation } = await this.verifiedGateway();
    const fetch = this.createGatewayFetch(
      gateway.clientBinding.spkiFingerprint,
    );
    const session: ModelGatewaySession = {
      gatewayAttestation,
      expiresAt: Date.now() + this.attestationCacheTimeToLiveMs,
      fetch: async (input, init) => {
        try {
          return await fetch(input, init);
        } catch (error) {
          if (
            this.modelGateway === session &&
            error instanceof VerificationError &&
            error.failure.code === 'binding.spki_fingerprint_mismatch'
          ) {
            this.modelGateway = undefined;
          }
          throw error;
        }
      },
    };
    return session;
  }

  private async getModelGateway(refresh: boolean) {
    if (
      !this.gatewayOptions.gatewayVerification?.includeSpkiFingerprint ||
      !this.attestationCacheTimeToLiveMs
    )
      return this.openModelGateway();
    if (
      !refresh &&
      this.modelGateway &&
      Date.now() < this.modelGateway.expiresAt
    )
      return this.modelGateway;
    if (!this.pendingGateway) {
      this.pendingGateway = this.openModelGateway()
        .then((session) => {
          this.modelGateway = session;
          return session;
        })
        .finally(() => {
          this.pendingGateway = undefined;
        });
    }
    return this.pendingGateway;
  }

  private async modelTransport(
    model: string,
    algorithm: PQRequestOptions['algorithm'],
    refresh = false,
  ) {
    const session = await this.getModelGateway(refresh);
    const gatewayAttestation = structuredClone(session.gatewayAttestation);
    const options: PQRequestOptions = {
      algorithm,
      baseUrl: this.baseUrl,
      apiKey: this.requestConfiguration.apiKey ?? '',
      headers: this.requestConfiguration.defaultHeaders,
      attestationCacheTtlMs: this.attestationCacheTimeToLiveMs,
      policy: this.gatewayOptions.modelVerification?.policy,
      verifiers: this.getModelVerifiers(model),
      fetch: session.fetch,
      checkMeasurements: this.golden
        ? async (evidence) => {
            await this.checkModelMeasurements(
              gatewayAttestation,
              evidence,
              false,
            );
          }
        : undefined,
    };
    return { options, gatewayAttestation };
  }

  override async verify(
    model: string,
    options: VerifyOptions = {},
  ): Promise<AttestationVerificationResult> {
    if (!this.encryptedSigningAlgorithm) return super.verify(model, options);
    const session = await this.modelTransport(
      model,
      this.encryptedSigningAlgorithm,
      options.forceRefresh,
    );
    const evidence = await exchange(
      {
        ...session.options,
        preflight: true,
        forceRefresh: options.forceRefresh,
      },
      '/v1/chat/completions',
      { model },
      this,
    );
    if (evidence instanceof Response)
      throw new VerificationError({
        code: 'binding.model_public_key_mismatch',
      });
    return {
      goldenMeasurements: await this.checkModelMeasurements(
        session.gatewayAttestation,
        evidence,
        options.forceRefresh ?? false,
      ),
      gateway: session.gatewayAttestation,
      models: [evidence],
      verifiedAt: Date.now(),
    };
  }

  private async sendModelRequest(
    request: Request,
    generation: number,
    count: number,
    algorithm: PQRequestOptions['algorithm'],
  ) {
    const url = new URL(request.url);
    const path = url.pathname as E2eeV4EndpointPath;
    if (
      request.method !== 'POST' ||
      !path.startsWith('/v1/') ||
      url.href !== new URL(path.slice(4), this.baseUrl).href ||
      ![
        '/v1/chat/completions',
        '/v1/embeddings',
        '/v1/rerank',
        '/v1/score',
        '/v1/images/generations',
      ].includes(path)
    ) {
      throw invalidInput({
        field: 'request',
        reason: 'unsupported_value',
        expected: 'an E2EE v4 model request',
      });
    }
    const { body: payload } = await decodeChatRequest({ request }, true);
    const headers = new Headers(request.headers);
    for (const name of [
      'authorization',
      'proxy-authorization',
      'api-key',
      'x-api-key',
      'cookie',
      'host',
      'transfer-encoding',
      'trailer',
    ])
      headers.delete(name);
    removeE2eeHeaders(headers);
    removeTransformedBodyHeaders(headers);
    const model = payload.model;
    const result = await retryInference(count, request.signal, async () => {
      const { options } = await this.modelTransport(model, algorithm);
      const response = await exchange(
        {
          ...options,
          signal: request.signal,
          requestHeaders: headers,
          reserve: (id) => this.reserveResponseId(id, generation),
          register: (record, attestation, lookup) => {
            this.retainVerification(
              record.id,
              generation,
              Promise.resolve(),
              async () => {
                const receipt = await lookup();
                return {
                  id: record.id,
                  completionId: record.id,
                  signatureKind: 'provider_tee',
                  signature: {
                    kind: 'provider_tee',
                    signer: attestation.signer,
                    signedText: record.text,
                    signature: String(receipt.signature),
                  },
                  attestation,
                  attestations: [attestation],
                };
              },
            );
          },
        },
        path,
        payload,
        this,
      );
      if (!(response instanceof Response))
        throw new VerificationError({
          code: 'e2ee.decryption_failed',
          details: { field: 'response' },
        });
      return { response };
    });
    return result.response;
  }

  private readonly gatewayOptions: NodeInferenceClientOptions;
  protected override readonly supportsGatewayEndpoints = true;
  readonly responses: InferenceResponses;
  readonly messages: InferenceMessages;

  /** Send a TypeSafe decision request and verify its decisionId with verifyResponse(). */
  systemOne<const Q extends typesafe.Questions>(
    request: SystemOneParams<Q>,
    options?: SystemOneRequestOptions,
  ): typesafe.APIPromise<SystemOneDecision<Q>> {
    const { retry, ...requestOptions } = options ?? {};
    const count = retryCount(retry?.maxRetries ?? this.maxRetries);
    const result = nativeResponse(count, options?.signal, (attempt) =>
      this.createTypeSafeClient(attempt).systemOne(request, requestOptions),
    );
    const response = result
      .then(({ response }) => response)
      .catch((error: unknown) => {
        options?.signal?.throwIfAborted();
        if (
          error instanceof Error &&
          (isApiError(error.cause) || isVerificationError(error.cause))
        ) {
          throw error.cause;
        }
        throw error;
      });
    return new typesafe.APIPromise(response, async (response) => {
      const decision = await (await result).call;
      for (const answer of Object.values(decision.answers)) {
        if (answer.type === 'box' && !('confidence' in answer))
          Object.assign(answer, { confidence: null });
      }
      return {
        ...decision,
        decisionId: response.headers.get('x-generation-id') as string,
      };
    });
  }

  private checkSystemOneSigning(): void {
    if (this.gatewayAlgorithm)
      throw invalidInput({
        field: 'signingAlgo',
        reason: 'unsupported_value',
        expected: 'Ed25519 or ECDSA for System One',
      });
  }

  /** @deprecated Use systemOne() instead. */
  readonly systemone: InferenceSystemOne = {
    create: async (request, options) => {
      this.checkSystemOneSigning();
      const generation = this.responseCacheGeneration;
      return createSystemOne({
        request,
        options,
        maxRetries: retryCount(options?.maxRetries ?? this.maxRetries),
        baseUrl: this.getBaseUrl(),
        encryptionEnabled: this.e2eeEnabled || this.ohttpEnabled,
        headers: this.createCompletionHeaders(options?.headers ?? {}),
        getSession: (model) => {
          const operation = this.startVerification(model);
          return options?.signal === undefined
            ? operation
            : awaitWithAbort({ operation, signal: options.signal });
        },
        registerResponse: (record) => this.registerResponse(record, generation),
      });
    },
  };

  protected constructor(options: NodeInferenceClientOptions) {
    const algorithm = options.signingAlgo;
    const pq = algorithm === 'ml-dsa-65' || algorithm === 'ml-dsa-87';
    super(
      pq
        ? { ...options, signingAlgo: 'ed25519', ohttp: false }
        : (options as InferenceTransportOptions),
    );
    if (pq) {
      if (this.e2eeVersion !== 4 || options.ohttp) {
        throw invalidInput({
          field: 'signingAlgo',
          reason: 'unsupported_value',
          expected: 'ML-DSA without OHTTP or E2EE v3',
        });
      }
      if (this.e2eeEnabled) {
        this.encryptedSigningAlgorithm = algorithm;
        this.encryptedFetch = (request, generation, count) =>
          this.sendModelRequest(request, generation, count, algorithm);
      } else {
        this.gatewayAlgorithm = algorithm;
      }
    }
    this.gatewayOptions = options;
    this.responses = createOnly(
      this.openai.responses,
      this.openai,
      this.maxRetries,
      'responses',
    );
    const anthropic = new ant.Anthropic({
      apiKey: '@nearai/inference-sdk-internal',
      defaultHeaders: {
        'anthropic-version':
          new Headers(options.headers).get('anthropic-version') ?? '2023-06-01',
      },
      baseURL: this.getBaseUrl(),
      dangerouslyAllowBrowser: true,
      maxRetries: 0,
      fetch: (input, init) => {
        const request = new Request(input, init);
        const url = new URL(request.url);
        // Anthropic includes v1 in its resource path; our base already names
        // the API prefix. Adapt only this wrapper, preserving custom prefixes.
        const sdkUrl = new URL('v1/messages', this.getBaseUrl());
        if (url.origin === sdkUrl.origin && url.pathname === sdkUrl.pathname) {
          url.pathname = new URL('messages', this.getBaseUrl()).pathname;
        }
        return this.nativeFetch(new Request(url, request), init);
      },
    });
    this.messages = createOnly(
      anthropic.messages,
      anthropic,
      this.maxRetries,
      'messages',
    );
  }

  private createTypeSafeClient(attempt?: NativeAttempt) {
    const systemOneUrl = new URL('systemone', this.getBaseUrl());
    return new typesafe.TypeSafeClient({
      apiKey: '@nearai/inference-sdk-internal',
      baseURL: this.getBaseUrl(),
      defaultModel: '', // Require the caller's model for deployment verification.
      dangerouslyAllowBrowser: true,
      compression: false,
      retry: { maxRetries: 0 },
      timeout: 120_000,
      logLevel: 'off',
      fetch: async (_url, init) => {
        const request = createRequest(systemOneUrl, init);
        const send = (wire: Request) =>
          this.sendSystemOneRequest(wire, 0, 'decision', attempt);
        try {
          return await (attempt
            ? attempt.fetch(request, init?.signal ?? request.signal, send)
            : send(request));
        } catch (error) {
          if (isApiError(error) && error.failure.code === 'api.http_status') {
            return new Response(null, { status: error.failure.details.status });
          }
          throw error;
        }
      },
    });
  }

  protected override async sendSystemOneRequest(
    request: Request,
    maxRetries: number,
    mode: 'raw' | 'decision' = 'raw',
    attempt?: NativeAttempt,
  ): Promise<Response> {
    const generation =
      attempt?.generation(this.responseCacheGeneration) ??
      this.responseCacheGeneration;
    this.checkSystemOneSigning();
    const captured = await captureSystemOne({
      request,
      maxRetries,
      validateDecision: mode === 'decision',
      attempt,
      encryptionEnabled: this.e2eeEnabled || this.ohttpEnabled,
      headers: this.createCompletionHeaders(request.headers),
      // Official clients use Chat's selected-key routing contract for self-hosted models.
      getSession: (model) =>
        awaitWithAbort({
          operation: this.startVerification(model),
          signal: request.signal,
        }),
    });
    this.registerResponse(captured.record, generation);
    return captured.response;
  }

  protected abstract fetchGatewayAttestation(): Promise<FetchedGatewayAttestation>;

  protected abstract createGatewayFetch(
    peerSpkiFingerprint?: string,
  ): typeof globalThis.fetch;

  private async verifiedGateway() {
    const gateway = await this.fetchGatewayAttestation();
    // Authenticate the Gateway before sending configured credentials to it.
    const gatewayAttestation = await verifyGatewayAttestation({
      attestation: gateway.attestation,
      clientBinding: gateway.clientBinding,
      policy: this.gatewayOptions.gatewayVerification?.policy,
      verifiers: this.gatewayOptions.gatewayVerification?.verifiers,
    });
    if (gatewayAttestation.signer.signingAlgo !== this.receiptAlgorithm) {
      throw new VerificationError({ code: 'signature.signer_mismatch' });
    }
    return { gateway, gatewayAttestation };
  }

  protected override async createVerificationState(
    model: string,
  ): Promise<
    InferenceSession<VerifiedCompletionResult, AttestationVerificationResult>
  > {
    const { gateway, gatewayAttestation } = await this.verifiedGateway();
    const ohttpKeyConfig = this.getOhttpKeyConfig(
      gateway.attestation.ohttpAttestation,
      gatewayAttestation.signer,
    );
    // Pin subsequent requests to the verified report's observed TLS peer.
    const gatewayFetch = this.createGatewayFetch(
      gateway.clientBinding.spkiFingerprint,
    );
    // Parse required OHTTP configuration before authenticated evidence requests.
    const completionFetch = this.createCompletionFetch(
      gatewayFetch,
      ohttpKeyConfig,
    );
    const controller = new AbortController();
    const { signal } = controller;
    const client = new CloudApiClient({
      ...this.gatewayOptions,
      // Evidence requests share the transport and cancellation owned by preflight.
      fetch: (input, init) => {
        signal.throwIfAborted();
        return gatewayFetch(new Request(input, { ...init, signal }));
      },
    });
    const transport: GatewaySessionTransport = {
      fetch: gatewayFetch,
      fetchModelMetadata: (model) => client.fetchModelMetadata(model),
      fetchModelAttestations: (params) => client.fetchModelAttestations(params),
      fetchCompletionSignature: (params) =>
        client.fetchCompletionSignature(params),
    };
    const modelAttestations = await this.verifyModelAttestations({
      model,
      transport,
      signal,
    }).catch((cause: unknown) => {
      // Cancel outstanding evidence I/O before a retry can start a new preflight.
      // Keep the original failure instead of replacing it with an abort error.
      controller.abort(cause);
      throw cause;
    });
    const eligibleModelAttestations = modelAttestations.filter(
      (attestation) =>
        attestation.signer.signingAlgo === this.signingAlgo &&
        attestation.signingPublicKey !== undefined,
    );
    const verifiedAt = Date.now();
    const buildSession = (
      candidates: VerifiedModelAttestation[],
    ): InferenceSession<
      VerifiedCompletionResult,
      AttestationVerificationResult
    > => {
      const selectedModelAttestation =
        this.modelKeyMode === 'ephemeral' && candidates.length > 1
          ? candidates[Math.floor(Math.random() * candidates.length)]
          : candidates[0];
      if (
        modelAttestations.length > 0 &&
        selectedModelAttestation === undefined
      ) {
        throw new VerificationError({ code: 'e2ee.model_public_key_required' });
      }
      const modelKey =
        selectedModelAttestation?.signingPublicKey !== undefined
          ? {
              signingAlgo: this.signingAlgo,
              publicKey: selectedModelAttestation.signingPublicKey,
            }
          : undefined;
      return {
        attestationResult: {
          gateway: gatewayAttestation,
          models: modelAttestations,
          verifiedAt,
        },
        modelKey,
        nextCandidate:
          this.modelKeyMode === 'ephemeral'
            ? () => {
                const remaining = candidates.filter(
                  (candidate) =>
                    candidate.signingPublicKey !==
                    selectedModelAttestation?.signingPublicKey,
                );
                return remaining.length === 0
                  ? undefined
                  : buildSession(remaining);
              }
            : undefined,
        transport: {
          ...transport,
          fetch: completionFetch,
        },
        verifyResponse: ({ id, requestBody, responseBody, signature }) => {
          if (
            this.modelKeyMode === 'ephemeral' &&
            signature.kind !== 'provider_tee'
          ) {
            throw new VerificationError({
              code: 'signature.kind_mismatch',
              details: { expected: 'provider_tee', actual: signature.kind },
            });
          }
          if (signature.kind === 'provider_tee') {
            if (selectedModelAttestation === undefined) {
              throw new VerificationError({
                code: 'signature.kind_mismatch',
                details: { expected: 'gateway', actual: signature.kind },
              });
            }
            verifyModelResponse({
              requestBody,
              responseBody,
              signature,
              attestation: selectedModelAttestation,
            });
            const matchingAttestations = findModelAttestationsForSignature({
              attestations: modelAttestations,
              signature,
            });
            return {
              id,
              completionId: id,
              signatureKind: 'provider_tee',
              signature,
              attestations: matchingAttestations,
              attestation: selectedModelAttestation,
            };
          }
          verifyGatewayResponse({
            responseId: id,
            requestBody,
            responseBody,
            signature,
            attestation: gatewayAttestation,
          });
          return {
            id,
            completionId: id,
            signatureKind: 'gateway',
            signature,
            attestation: gatewayAttestation,
          };
        },
      };
    };
    return buildSession(eligibleModelAttestations);
  }

  /** NEAR deployments use model evidence; Incognito sessions verify only the Gateway. */
  private async verifyModelAttestations({
    model,
    transport,
    signal,
  }: VerifyModelAttestationsParams): Promise<VerifiedModelAttestation[]> {
    const metadata = this.gatewayAlgorithm
      ? undefined
      : await transport.fetchModelMetadata(model);
    signal.throwIfAborted();
    if (!metadata || !supportsNearModelAttestation(metadata)) {
      const { deploymentPolicy, modelVerification } = this.gatewayOptions;
      if (
        this.e2eeEnabled ||
        deploymentPolicy !== undefined ||
        modelVerification?.policy !== undefined ||
        modelVerification?.verifiers?.deployment !== undefined
      ) {
        throw new VerificationError({
          code: 'policy.model_attestation_required',
        });
      }
      return [];
    }

    const fetchedModelAttestations = await transport.fetchModelAttestations({
      model,
      signingAlgo: this.signingAlgo,
      ...(this.modelKeyMode === undefined
        ? {}
        : { keyMode: this.modelKeyMode }),
    });
    signal.throwIfAborted();
    if (fetchedModelAttestations.attestations.length === 0) {
      throw new VerificationError({
        code: 'policy.model_attestation_required',
      });
    }
    const modelVerifiers = this.getModelVerifiers(model);
    const pending = fetchedModelAttestations.attestations.map((attestation) =>
      verifyModelAttestation({
        attestation,
        clientBinding: fetchedModelAttestations.clientBinding,
        policy: this.gatewayOptions.modelVerification?.policy,
        verifiers: modelVerifiers,
      }),
    );
    if (this.modelKeyMode !== 'ephemeral') return Promise.all(pending);
    const results = await Promise.allSettled(pending);
    const attestations = results.flatMap((result) =>
      result.status === 'fulfilled' ? [result.value] : [],
    );
    if (attestations.length === 0) {
      const failed = results.find((result) => result.status === 'rejected');
      if (failed?.status === 'rejected') throw failed.reason;
      throw new VerificationError({
        code: 'policy.model_attestation_required',
      });
    }
    return attestations;
  }
}

/** Browser-compatible verified Chat Completions transport. */
export class InferenceClient extends InferenceClientBase {
  private readonly attestationClient: AttestationClient;

  constructor(options: InferenceClientOptions = {}) {
    super(options);
    this.attestationClient = new AttestationClient(options);
  }

  protected override fetchGatewayAttestation(): Promise<FetchedGatewayAttestation> {
    return this.attestationClient.fetchGatewayAttestation({
      signingAlgo: this.receiptAlgorithm,
      includeSpkiFingerprint: false,
    });
  }

  protected override createGatewayFetch(): typeof globalThis.fetch {
    return globalThis.fetch.bind(globalThis);
  }
}

const nativeAttempt = Symbol('native inference attempt');
type NativeRequestInit = RequestInit & { [nativeAttempt]?: NativeAttempt };
type ProviderCall = Promise<unknown> & { asResponse(): Promise<Response> };
type ProviderClient = openai.OpenAI | ant.Anthropic;

function createOnly(
  resource: openai.OpenAI.Chat.Completions,
  client: openai.OpenAI,
  maxRetries: number,
  path: string,
): InferenceChatCompletions;
function createOnly(
  resource: openai.OpenAI.Responses,
  client: openai.OpenAI,
  maxRetries: number,
  path: string,
): InferenceResponses;
function createOnly(
  resource: ant.Anthropic.Messages,
  client: ant.Anthropic,
  maxRetries: number,
  path: string,
): InferenceMessages;
function createOnly(
  resource: {
    create(
      body: never,
      options: {
        maxRetries: number;
        signal?: AbortSignal | null;
        fetchOptions?: object;
      },
    ): ProviderCall;
  },
  client: ProviderClient,
  maxRetries: number,
  path: string,
): { create(body: never, options?: object): unknown } {
  return {
    create: (
      body: never,
      options?: {
        maxRetries?: number;
        fetchOptions?: object;
        signal?: AbortSignal | null;
      },
    ) => {
      const count = retryCount(options?.maxRetries ?? maxRetries);
      const single = { ...options, maxRetries: 0 };
      if (!count) return resource.create(body, single);
      const started = Date.now();
      const controller = new AbortController();
      const signals = [controller.signal];
      if (options?.signal) signals.push(options.signal);
      const fetchSignal = (options?.fetchOptions as RequestInit | undefined)
        ?.signal;
      if (fetchSignal) signals.push(fetchSignal);
      const signal = AbortSignal.any(signals);
      const result = nativeResponse(count, signal, (attempt) =>
        resource.create(body, {
          ...single,
          signal,
          fetchOptions: { ...options?.fetchOptions, [nativeAttempt]: attempt },
        }),
      ).catch((error: unknown) => {
        if (signal.aborted)
          throw client instanceof ant.Anthropic
            ? new ant.APIUserAbortError()
            : new openai.APIUserAbortError();
        throw error;
      });
      // Keep raw response access lazy. The successful native promise owns parsing,
      // body deadlines, streaming, and response IDs.
      const props = result.then(({ response }) => ({
        response,
        options: { ...single, method: 'post' as const, path, body, signal },
        controller,
        startTime: started,
        requestLogID: path,
        retryOfRequestLogID: undefined,
      }));
      const parse = () => result.then(({ call }) => call);
      return client instanceof ant.Anthropic
        ? new ant.APIPromise(client, props, parse)
        : new openai.APIPromise(client, props, parse);
    },
  };
}

function createOpenAiClient({
  baseUrl,
  fetch,
  requestConfiguration,
}: CreateOpenAiClientParams): openai.OpenAI {
  return new openai.OpenAI({
    apiKey: requestConfiguration.apiKey ?? OPENAI_WRAPPER_API_KEY,
    baseURL: baseUrl,
    maxRetries: 0,
    dangerouslyAllowBrowser: true,
    defaultHeaders: createOpenAiDefaultHeaders(requestConfiguration),
    fetch,
  });
}

function createOpenAiDefaultHeaders(
  requestConfiguration: CloudApiRequestConfiguration,
): Record<string, string | null> {
  const headers: Record<string, string | null> = {};
  for (const [name, value] of requestConfiguration.defaultHeaders) {
    headers[name] = value;
  }
  if (requestConfiguration.apiKey !== undefined) {
    delete headers.authorization;
    delete headers['api-key'];
  } else if (!requestConfiguration.defaultHeaders.has('authorization')) {
    // OpenAI's wrapper requires an explicit authentication decision even when
    // an aggregator uses a different header name.
    headers.authorization = null;
  }
  return headers;
}

function awaitWithAbort<T>({
  operation,
  signal,
}: AwaitWithAbortParams<T>): Promise<T> {
  if (signal.aborted) {
    return Promise.reject(signal.reason);
  }
  return new Promise((resolve, reject) => {
    const abort = (): void => reject(signal.reason);
    signal.addEventListener('abort', abort, { once: true });
    void operation.then(
      (value) => {
        signal.removeEventListener('abort', abort);
        resolve(value);
      },
      (cause: unknown) => {
        signal.removeEventListener('abort', abort);
        reject(cause);
      },
    );
  });
}

function createRequest(
  input: RequestInfo | URL,
  init: RequestInit | undefined,
): Request {
  try {
    return new Request(input, init);
  } catch (cause) {
    throw new ApiError(
      {
        code: 'api.invalid_input',
        details: {
          field: 'request',
          reason: 'invalid_url',
          expected: 'a valid HTTP request',
        },
      },
      { cause },
    );
  }
}

function captureRequestEntityBody(request: Request): Promise<Uint8Array> {
  const body = request
    .clone()
    .arrayBuffer()
    .then((body) => new Uint8Array(body));
  void body.catch(() => undefined);
  return body;
}

/** Capture full signed bytes while exposing SSE records only through the terminal event. */
function captureCompletionResponse(
  response: Response,
  protocol: CompletionProtocol,
  wire: Uint8Array[] | undefined,
  register: (id: string, body: Promise<Uint8Array>) => void,
) {
  if (!response.body) return response;
  let resolveBody!: (body: Uint8Array) => void;
  let rejectBody!: (reason: unknown) => void;
  const responseBody = new Promise<Uint8Array>((resolve, reject) => {
    resolveBody = resolve;
    rejectBody = reject;
  });
  void responseBody.catch(() => undefined);

  const chunks = wire ?? [];
  const streaming = isServerSentEventResponse(response);
  const headerId =
    protocol === 'inference-id'
      ? response.headers.get('Inference-Id')
      : undefined;
  if (protocol === 'inference-id' && (!headerId?.trim() || streaming))
    throw invalidCompletionId();
  const framing = new TextDecoder('latin1');
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let pending: Uint8Array = new Uint8Array();
  let terminal: Uint8Array | undefined;
  let streamError: ApiError | undefined;
  let id: string | undefined;
  function failStream(
    controller: TransformStreamDefaultController<Uint8Array>,
    error: ApiError,
  ) {
    streamError = error;
    rejectBody(error);
    chunks.length = 0;
    controller.terminate();
  }
  function frame(
    chunk: Uint8Array,
    eof: boolean,
    controller: TransformStreamDefaultController<Uint8Array>,
  ) {
    if (terminal) return;
    const bytes = pending.length ? concatChunks([pending, chunk]) : chunk;
    const { records, pending: rest } = takeCompleteSseRecords(
      framing.decode(bytes),
      eof,
    );
    let offset = 0;
    for (const { value, separator } of eof && rest
      ? [...records, { value: rest, separator: '' }]
      : records) {
      const end = offset + value.length + separator.length;
      const record = bytes.subarray(offset, end);
      offset = end;
      let observed: ReturnType<typeof observeReceiptEvent>;
      try {
        const text = decoder.decode(record, { stream: separator !== '' });
        observed = observeReceiptEvent(protocol, text, separator !== '', id);
      } catch (cause) {
        return failStream(
          controller,
          isApiError(cause) ? cause : invalidCompletionId(cause),
        );
      }
      if (observed.providerError) {
        // Native SDKs consume the upstream error event, but it cannot produce a receipt.
        controller.enqueue(record);
        return failStream(controller, invalidCompletionId());
      }
      if (observed.id !== undefined && id === undefined) {
        register(observed.id, responseBody);
        id = observed.id;
      }
      if (observed.terminal) {
        if (id === undefined)
          return failStream(controller, invalidCompletionId());
        terminal = record;
        break;
      }
      controller.enqueue(record);
    }
    pending = terminal ? new Uint8Array() : bytes.subarray(offset);
  }
  const transform = new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      if (!wire) chunks.push(chunk.slice());
      if (streaming) frame(chunk, false, controller);
      else controller.enqueue(chunk);
    },
    flush(controller) {
      const bytes = concatChunks(chunks);
      chunks.length = 0;
      if (streaming) {
        frame(new Uint8Array(), true, controller);
        if (streamError) return;
        if (id === undefined || (protocol === 'messages' && !terminal))
          return failStream(controller, invalidCompletionId());
      } else {
        let jsonId: string;
        try {
          jsonId =
            headerId ?? parseCompletionId(JSON.parse(decoder.decode(bytes)));
        } catch (cause) {
          throw invalidCompletionId(cause);
        }
        register(jsonId, responseBody);
      }
      resolveBody(bytes);
      if (terminal) controller.enqueue(terminal);
    },
  });
  void response.body
    .pipeTo(transform.writable)
    .catch((cause: unknown) =>
      rejectBody(
        cause ?? new DOMException('Response stream cancelled', 'AbortError'),
      ),
    );
  const headers = new Headers(response.headers);
  let body = transform.readable;
  if (streaming) {
    removeTransformedBodyHeaders(headers);
    body = drainSseRecords(body, () => streamError);
  }
  return new Response(body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function concatChunks(chunks: readonly Uint8Array[]): Uint8Array {
  const length = chunks.reduce((total, chunk) => total + chunk.byteLength, 0);
  const body = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return body;
}

function observeReceiptEvent(
  protocol: CompletionProtocol,
  record: string,
  complete: boolean,
  previousId: string | undefined,
): { id?: string; terminal?: boolean; providerError?: boolean } {
  const eventName = getSseEvent(record);
  if (protocol === 'messages' && !complete) throw invalidCompletionId();
  const data = getSseRecordData(record);
  if (!data && eventName !== 'error') return {};
  if (data === '[DONE]' && eventName !== 'error' && protocol !== 'messages')
    return { terminal: true };
  const event: Record<string, unknown> = JSON.parse(data);
  if (!event || typeof event !== 'object' || Array.isArray(event))
    throw invalidCompletionId();
  if (
    eventName === 'error' ||
    event.type === 'error' ||
    (protocol !== 'messages' && 'error' in event)
  )
    return { providerError: true };
  if (protocol === 'messages') {
    if (
      typeof event.type !== 'string' ||
      !event.type ||
      (eventName !== undefined && eventName !== event.type)
    ) {
      throw invalidCompletionId();
    }
    if (event.type === 'message_stop') return { terminal: true };
    if (event.type !== 'message_start') return {};
    if (previousId !== undefined) throw invalidCompletionId();
    return { id: parseCompletionId(event.message) };
  }
  const terminal =
    protocol === 'responses' &&
    (event.type === 'response.completed' ||
      event.type === 'response.incomplete' ||
      event.type === 'response.failed');
  if (!terminal && !((protocol === 'responses' ? 'response' : 'id') in event))
    return {};
  const id = parseCompletionId(
    protocol === 'responses' ? event.response : event,
  );
  if (previousId !== undefined && id !== previousId)
    throw invalidCompletionId();
  return { id, terminal };
}

function parseCompletionId(value: unknown): string {
  const parsed = v.safeParse(CompletionResponseIdSchema, value);
  if (!parsed.success) {
    throw invalidCompletionId();
  }
  return parsed.output.id;
}

function invalidCompletionId(cause?: unknown): ApiError {
  return new ApiError(
    {
      code: 'api.invalid_response',
      details: {
        path: 'completion response ID or SSE lifecycle',
        expected: 'a non-empty ID and a complete valid stream',
        actual: 'missing or invalid',
      },
    },
    cause === undefined ? undefined : { cause },
  );
}

function invalidInput(
  details: Extract<
    ApiError['failure'],
    { code: 'api.invalid_input' }
  >['details'],
  cause?: unknown,
): ApiError {
  return new ApiError(
    { code: 'api.invalid_input', details },
    cause === undefined ? undefined : { cause },
  );
}
