import { gcm } from '@noble/ciphers/aes';
import { sha512 } from '@noble/hashes/sha512';
import {
  bytesToHex,
  concatBytes,
  hexToBytes,
  utf8ToBytes,
} from '@noble/hashes/utils';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { KEM_MLKEM768_X25519 } from '@panva/hpke-noble';
import {
  AEAD_AES_256_GCM,
  CipherSuite,
  KDF_HKDF_SHA256,
  type SenderContext,
} from 'hpke';
import * as v from 'valibot';
import { mapModelAttestation } from '../boundaries/cloud-api';
import {
  CloudApiModelAttestationSchema,
  CloudApiUnavailableSignatureResponseSchema,
} from '../schemas';
import type { E2eeV4EndpointPath } from '../types/e2ee';
import type { SecureChatJsonObject } from '../types/inference-client';
import type {
  ModelAttestationPolicy,
  ModelAttestationVerifiers,
  VerifiedModelAttestation,
} from '../types/verification';
import { awaitWithAbort } from '../utils/abort';
import { ApiError, VerificationError } from '../utils/errors';
import {
  getSseEvent,
  getSseRecordData,
  takeCompleteSseRecords,
} from '../utils/sse';
import { verifyModelAttestation } from './attestation-model';
import {
  decodeE2eeV4ResponseFrame,
  E2EE_V4_REQUEST_DOMAIN,
  E2EE_V4_RESPONSE_DOMAIN,
  E2EE_V4_SUPPORTED_ENDPOINTS,
  encodeE2eeV4RequestFrame,
  STREAM_ENDPOINTS,
  validateV4OuterEnvelope,
} from './e2ee-v4';
import { embeddingReceiptId } from './embedding-response';
import { imageReceiptId } from './image-response';

import { type PQModelBinding, verifyPQModelBinding } from './pq-model';
import { dispatch, withRetryDelay } from './retry';

export type PQRequestOptions = {
  baseUrl: string;
  apiKey: string;
  algorithm: PQModelBinding['algorithm'];
  /** Reuse this options object for cached evidence. Zero disables caching. */
  attestationCacheTtlMs?: number;
  policy?: ModelAttestationPolicy;
  verifiers?: ModelAttestationVerifiers;
  forceRefresh?: boolean;
  preflight?: boolean;
  selection?: ModelSelection;
  requestHeaders?: Headers;
  reserve?: (id: string) => () => void;
  register?: (
    record: PQRecord,
    attestation: VerifiedModelAttestation,
    verify: () => Promise<SecureChatJsonObject>,
  ) => void;
  headers?: Headers;
  /** Override the built-in verifier and return authenticated report data. */
  verifyQuote?: (
    report: SecureChatJsonObject,
    challenge: Uint8Array,
  ) => Promise<Uint8Array>;
  /** Gateway transport, including TLS pinning when configured. */
  fetch?: typeof globalThis.fetch;
  signal?: AbortSignal;
};

type Selected = {
  attestation?: VerifiedModelAttestation;
  pin: string;
  signing: Uint8Array;
  encryption: Uint8Array;
};
type ModelSelection = {
  keys: Selected;
  entry: Entry;
  scope: string;
  cached: boolean;
};

type Entry = {
  started: number;
  challenge: Uint8Array;
  evidence: unknown;
  retired?: ReadonlySet<string>;
  verified?: readonly Selected[];
  policy?: ModelAttestationPolicy;
  verifiers?: ModelAttestationVerifiers;
};
const evidenceCache = new WeakMap<object, Map<string, Entry>>();
const pendingEvidence = new WeakMap<object, Map<string, Promise<void>>>();

// Wait for an earlier cache fill, then recheck policy and retired keys locally.
async function acquireEvidence(
  owner: object,
  scope: string,
  signal?: AbortSignal,
) {
  const pending =
    pendingEvidence.get(owner) ?? new Map<string, Promise<void>>();
  pendingEvidence.set(owner, pending);
  signal?.throwIfAborted();
  const prior = pending.get(scope);
  let release!: () => void;
  const done = new Promise<void>((resolve) => {
    release = resolve;
  });
  pending.set(scope, done);
  const unlock = () => {
    if (pending.get(scope) === done) pending.delete(scope);
    release();
  };
  if (prior) {
    try {
      if (signal) await awaitWithAbort({ operation: prior, signal });
      else await prior;
    } catch (error) {
      // Abort this caller now, but keep later waiters behind the active fill.
      void prior.then(unlock);
      throw error;
    }
  }
  return unlock;
}

export type PQRecord = {
  id: string;
  algorithm: PQModelBinding['algorithm'];
  address: string;
  publicKey: string;
  text: string;
};
function bindingError(cause?: unknown) {
  return new VerificationError(
    { code: 'binding.model_public_key_mismatch' },
    { cause },
  );
}

function invalid(): never {
  throw new VerificationError({
    code: 'e2ee.decryption_failed',
    details: { field: 'response' },
  });
}

class MetadataReadError extends Error {}

// Count actual decoded bytes, including chunked responses without Content-Length.
async function readMetadata(
  response: Response,
  limit = 8 << 20,
): Promise<string> {
  const reader = response.body?.getReader();
  if (!reader) return '';
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let text = '';
  let size = 0;
  try {
    for (;;) {
      const chunk = await reader.read().catch((cause: unknown) => {
        throw new MetadataReadError('Metadata read interrupted', { cause });
      });
      if (chunk.done) return text + decoder.decode();
      size += chunk.value.byteLength;
      if (size > limit)
        throw new ApiError({
          code: 'api.invalid_response',
          details: {
            path: 'body',
            expected: 'bounded response',
            actual: 'response too large',
          },
        });
      text += decoder.decode(chunk.value, { stream: true });
    }
  } catch (error) {
    await reader.cancel().catch(() => {});
    throw error;
  } finally {
    reader.releaseLock();
  }
}

async function readModelEvidence(response: Response): Promise<unknown> {
  try {
    return JSON.parse(await readMetadata(response));
  } catch (cause) {
    if (cause instanceof ApiError) throw cause;
    if (cause instanceof MetadataReadError) {
      throw new ApiError(
        {
          code: 'api.transport_failed',
          details: { resource: 'model_attestation', reason: 'response_body' },
          retryable: true,
        },
        { cause },
      );
    }
    throw new ApiError(
      { code: 'api.invalid_json', details: { resource: 'model_attestation' } },
      { cause },
    );
  }
}

// Keep the active pair first until it is retired or fails a fresh check.
function chooseActive(verified: Selected[], prior?: Selected): Selected[] {
  if (verified.length < 2) return verified;
  const previous = verified.findIndex((item) => item.pin === prior?.pin);
  const index =
    previous < 0 ? Math.floor(Math.random() * verified.length) : previous;
  [verified[0], verified[index]] = [verified[index], verified[0]];
  return verified;
}

async function select(
  entry: Entry,
  model: string,
  options: PQRequestOptions,
): Promise<Selected[]> {
  const { algorithm, verifyQuote } = options;
  const evidence = object(entry.evidence);
  const reports = evidence.model_attestations;
  if (!Array.isArray(reports)) throw bindingError();
  let collateralError: VerificationError | undefined;
  let failure: VerificationError | undefined;
  const checks = reports.map(
    async (candidate): Promise<Selected | undefined> => {
      options.signal?.throwIfAborted();
      try {
        const report = object(candidate);
        const challenge = entry.challenge;
        if (
          report.signing_algo !== algorithm ||
          report.model_name !== model ||
          report.key_mode !== 'ephemeral' ||
          report.request_nonce !== bytesToHex(challenge)
        )
          return undefined;
        const encryption = decode(report.encryption_public_key);
        const signing = decode(report.signing_public_key);
        if (entry.retired?.has(digest(concatBytes(encryption, signing))))
          return undefined;
        if (report.signing_address !== digest(signing))
          throw new Error('Signing address does not match the signing key');
        if (verifyQuote) {
          const reportData = await verifyQuote(
            structuredClone(report),
            challenge.slice(),
          );
          const pin = verifyPQModelBinding({
            model,
            algorithm,
            signing,
            encryption,
            nonce: challenge,
            reportData,
          });
          return { pin, signing, encryption, attestation: undefined };
        }
        const attestation = await verifyModelAttestation({
          attestation: mapModelAttestation(
            v.parse(CloudApiModelAttestationSchema, report),
            'model',
          ),
          clientBinding: {
            nonce: bytesToHex(challenge),
            ephemeralModel: model,
            ephemeralSigningAlgo: algorithm,
          },
          policy: options.policy,
          verifiers: options.verifiers,
        });
        if (!attestation.modelKeyId) throw bindingError();
        return {
          pin: attestation.modelKeyId,
          signing,
          encryption,
          attestation,
        };
      } catch (error) {
        if (
          error instanceof VerificationError &&
          error.failure.code === 'quote.collateral_unavailable' &&
          error.retryable
        ) {
          collateralError = error;
        } else {
          failure = bindingError(error);
        }
        return undefined;
      }
    },
  );
  const verified = (await Promise.all(checks)).filter(
    (value): value is Selected => value !== undefined,
  );
  options.signal?.throwIfAborted();
  if (!verified.length && !entry.retired) {
    throw failure ?? collateralError ?? bindingError();
  }
  return chooseActive(verified, entry.verified?.[0]);
}

export function modelReceiptText(
  algorithm: PQRecord['algorithm'],
  address: string,
  pin: string,
  id: Uint8Array,
  path: E2eeV4EndpointPath,
  model: string,
  stream: boolean,
  body: Uint8Array,
  responseHash: Uint8Array,
) {
  return JSON.stringify([
    'nearai-e2ee-receipt-v1',
    algorithm,
    address,
    pin.slice(2),
    bytesToHex(id),
    path,
    model,
    stream,
    'success',
    digest(body),
    bytesToHex(responseHash),
  ]);
}

export function verifyPQReceipt(
  record: Omit<PQRecord, 'id'>,
  receipt: SecureChatJsonObject,
) {
  const { algorithm, address, publicKey, text } = record;
  try {
    const signing = decode(publicKey);
    const signer = algorithm === 'ml-dsa-65' ? ml_dsa65 : ml_dsa87;
    if (
      receipt.signing_algo === algorithm &&
      receipt.signing_address === address &&
      digest(signing) === address &&
      (receipt.signature_kind === undefined ||
        receipt.signature_kind === 'provider_tee') &&
      receipt.text === text &&
      signer.verify(decode(receipt.signature), utf8ToBytes(text), signing)
    )
      return;
  } catch {
    throw new VerificationError({
      code: 'signature.invalid',
      details: { signingAlgo: record.algorithm },
    });
  }
  throw new VerificationError({
    code: 'signature.invalid',
    details: { signingAlgo: record.algorithm },
  });
}

export function pqStreamData(record: string): string {
  if (getSseEvent(record) === 'error') return invalid();
  return getSseRecordData(record);
}

/** Only an authenticated event can establish the stream ID. */
export function checkPQStreamId(
  current: string | undefined,
  value: SecureChatJsonObject,
  outer: SecureChatJsonObject,
  event: boolean,
): string | undefined {
  if (event && value.id != null) {
    if (typeof value.id !== 'string') return invalid();
    if (!value.id.trim()) delete value.id;
    else if (current !== undefined && current !== value.id) return invalid();
    else current = value.id;
  }
  const expected = event ? value.id : current;
  if (outer.id != null && outer.id !== expected) return invalid();
  return current;
}

function object(value: unknown): SecureChatJsonObject {
  if (!value || typeof value !== 'object' || Array.isArray(value))
    return invalid();
  return value as SecureChatJsonObject;
}

function decode(value: unknown): Uint8Array {
  if (typeof value !== 'string' || !/^[a-fA-F0-9]+$/.test(value))
    return invalid();
  return hexToBytes(value);
}

const zero = Uint8Array.of(0);
const digest = (bytes: Uint8Array) => bytesToHex(sha512(bytes));

/** Register receipt verification only after consuming the complete encrypted response. */
export async function exchange(
  options: PQRequestOptions,
  path: E2eeV4EndpointPath,
  payload: SecureChatJsonObject,
  owner: object = options,
): Promise<Response | ModelSelection> {
  const { algorithm, apiKey, baseUrl, verifyQuote, signal } = options;
  const transport = options.fetch ?? globalThis.fetch.bind(globalThis);
  const raw = JSON.stringify(payload);
  const input = object(JSON.parse(raw));
  const model = input.model;
  const stream = input.stream === undefined ? false : input.stream;
  const streamingPath = STREAM_ENDPOINTS.has(path);
  if (
    !E2EE_V4_SUPPORTED_ENDPOINTS.includes(path) ||
    !['ml-dsa-65', 'ml-dsa-87'].includes(algorithm) ||
    typeof model !== 'string' ||
    typeof stream !== 'boolean' ||
    (!streamingPath && input.stream !== undefined)
  )
    return invalid();

  const send = async (route: string, init: RequestInit = {}) => {
    const headers = new Headers(options.headers);
    if (init.method === 'POST')
      options.requestHeaders?.forEach((value, name) => {
        headers.set(name, value);
      });
    new Headers(init.headers).forEach((v, k) => {
      headers.set(k, v);
    });
    if (apiKey) headers.set('Authorization', `Bearer ${apiKey}`);
    const url = new URL(route, baseUrl);
    const receipt = route.startsWith('signature/');
    const request: RequestInit = {
      ...init,
      headers,
      // A later verification has an independent lifetime.
      signal: receipt ? undefined : signal,
      redirect: 'error',
    };
    const response =
      init.method === 'POST'
        ? await dispatch(transport, new Request(url, request), 'completion')
        : await transport(url, request);
    if (!response.ok && !receipt) {
      let stale = false;
      let unavailable = false;
      if (init.method === 'POST' && [409, 429, 503].includes(response.status)) {
        const error = await readMetadata(response, 64 << 10)
          .then(JSON.parse)
          .catch(() => null);
        const code = error?.error?.code;
        stale = response.status === 409 && code === 'stale_model_key';
        unavailable =
          response.status !== 409 && code === 'ephemeral_replica_unavailable';
        const current = cache.get(scope);
        if ((stale || unavailable) && current) {
          const failed = digest(concatBytes(encryption, signing));
          const retired = new Set(current.retired);
          retired.add(failed);
          const remaining = current.verified?.filter(
            (item) =>
              digest(concatBytes(item.encryption, item.signing)) !== failed,
          );
          const verified =
            remaining && chooseActive(remaining, current.verified?.[0]);
          cache.set(scope, { ...current, retired, verified });
        }
      }
      await response.body?.cancel().catch(() => {});
      const failure = new ApiError({
        code: 'api.http_status',
        details: {
          resource: init.method === 'POST' ? 'completion' : 'model_attestation',
          status: response.status,
        },
        retryable:
          stale || [408, 429, 500, 502, 503, 504].includes(response.status),
      });
      if (init.method === 'POST' && !stale && !unavailable)
        throw withRetryDelay(failure, response);
      throw failure;
    }
    return response;
  };
  const cache = evidenceCache.get(owner) ?? new Map<string, Entry>();
  evidenceCache.set(owner, cache);
  const scope = JSON.stringify([baseUrl, model, algorithm, !!verifyQuote]);
  const ttl = options.attestationCacheTtlMs ?? 3_600_000;
  let entry: Entry | undefined;
  let keys: Selected | undefined;
  const retiredWhileVerifying = (keys: Selected) =>
    cache
      .get(scope)
      ?.retired?.has(digest(concatBytes(keys.encryption, keys.signing)));
  const verifyEntry = (candidate: Entry) => {
    signal?.throwIfAborted();
    const operation = select(candidate, model, options);
    return signal ? awaitWithAbort({ operation, signal }) : operation;
  };
  let hit = false;
  if (options.selection) {
    if (options.selection.scope !== scope) throw bindingError();
    ({ entry, keys } = options.selection);
  } else {
    const unlock =
      ttl > 0 ? await acquireEvidence(owner, scope, signal) : undefined;
    try {
      signal?.throwIfAborted();
      const started = performance.now();
      const cached = cache.get(scope);
      entry = cached;
      let verified: readonly Selected[] | undefined;

      if (
        !options.forceRefresh &&
        entry &&
        entry.policy === options.policy &&
        entry.verifiers === options.verifiers &&
        started - entry.started < ttl
      ) {
        verified =
          (!verifyQuote && entry.verified) || (await verifyEntry(entry));
        keys = verified[0];
      }
      hit = keys !== undefined;
      if (!entry || !keys) {
        const challenge = globalThis.crypto.getRandomValues(new Uint8Array(32));
        const query = new URLSearchParams({
          model,
          signing_algo: algorithm,
          key_mode: 'ephemeral',
          nonce: bytesToHex(challenge),
        });
        const evidence = await readModelEvidence(
          await send(`attestation/report?${query}`),
        );
        entry = {
          started,
          challenge,
          evidence,
          policy: options.policy,
          verifiers: options.verifiers,
        };
        verified = await verifyEntry(entry);
        keys = verified[0];
        if (!keys) throw bindingError();
      }

      if (cache.get(scope) !== cached && retiredWhileVerifying(keys))
        throw bindingError();
      if (ttl > 0 && cache.get(scope) === cached) {
        if (entry.verified !== verified) entry = { ...entry, verified };
        if (!cached && cache.size >= 32)
          cache.delete(cache.keys().next().value ?? '');
        cache.set(scope, entry);
      }
    } finally {
      unlock?.();
    }
  }
  if (options.preflight) return { keys, entry, scope, cached: hit };
  const { pin, signing, encryption, attestation } = keys;
  const address = digest(signing);
  const prepared = await preparePQEnvelope({
    algorithm,
    model,
    path,
    stream,
    raw: utf8ToBytes(raw),
    pin,
    encryption,
    signal,
    reserve: options.reserve,
  });
  const { body, requestNonce: id, headers } = prepared;
  if (cache.get(scope) !== entry && retiredWhileVerifying(keys))
    throw bindingError();
  signal?.throwIfAborted();
  const result = await send(path.slice('/v1/'.length), {
    method: 'POST',
    body,
    headers,
  });
  return prepared.decryptResponse(result, (lookup, responseDigest) => {
    if (options.register) {
      if (!attestation) return invalid();
      const text = modelReceiptText(
        algorithm,
        address,
        pin,
        id,
        path,
        model,
        stream,
        utf8ToBytes(body),
        responseDigest,
      );
      const record = {
        id: lookup,
        algorithm,
        address,
        publicKey: bytesToHex(signing),
        text,
      };
      options.register(record, structuredClone(attestation), () =>
        lookupPQReceipt(send, record),
      );
    }
  });
}

type EnvelopeParams = {
  algorithm: PQRequestOptions['algorithm'];
  model: string;
  path: E2eeV4EndpointPath;
  stream: boolean;
  raw: Uint8Array;
  pin: string;
  encryption: Uint8Array;
  signal?: AbortSignal;
  reserve?: PQRequestOptions['reserve'];
};

/** Shared v4 request and response context for verified X-Wing keys. */
export async function preparePQEnvelope({
  algorithm,
  model,
  path,
  stream,
  raw,
  pin,
  encryption,
  signal,
  reserve,
}: EnvelopeParams) {
  const streamingPath = STREAM_ENDPOINTS.has(path);
  const bundle = hexToBytes(pin);
  const id = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const flag = Uint8Array.of(Number(stream));
  const frame = encodeE2eeV4RequestFrame({
    requestNonce: id,
    clientUnixSecs: Math.floor(Date.now() / 1000),
    innerJsonBytes: raw,
  });
  const info = concatBytes(
    utf8ToBytes(E2EE_V4_REQUEST_DOMAIN),
    bundle,
    zero,
    utf8ToBytes(path),
    zero,
    utf8ToBytes(model),
    zero,
    flag,
  );
  const hpke = new CipherSuite(
    KEM_MLKEM768_X25519,
    KDF_HKDF_SHA256,
    AEAD_AES_256_GCM,
  );
  const { encapsulatedSecret, ctx } = await hpke.SetupSender(
    await hpke.DeserializePublicKey(encryption),
    { info },
  );
  const sealed = await ctx.Seal(frame, info);
  const body = JSON.stringify({
    model,
    encrypted_request: bytesToHex(concatBytes(encapsulatedSecret, sealed)),
    ...(streamingPath ? { stream } : {}),
  });
  const headers = {
    'Content-Type': 'application/json',
    'X-Encryption-Version': '4',
    'X-Signing-Algo': algorithm,
    'X-Model-Pub-Key': pin,
    'X-Key-Mode': 'ephemeral',
    'X-No-Aliasing': 'true',
  };
  return {
    body,
    headers,
    requestNonce: id.slice(),
    decryptResponse: (result: Response, complete?: ReceiptCallback) =>
      decryptPQResponse(
        result,
        { ctx, bundle, id, path, stream, flag, signal, reserve },
        complete,
      ),
  };
}

type ReceiptCallback = (lookup: string, responseDigest: Uint8Array) => void;

function decryptPQResponse(
  result: Response,
  {
    ctx,
    bundle,
    id,
    path,
    stream,
    flag,
    signal,
    reserve,
  }: Pick<EnvelopeParams, 'path' | 'stream' | 'signal' | 'reserve'> & {
    ctx: SenderContext;
    bundle: Uint8Array;
    id: Uint8Array;
    flag: Uint8Array;
  },
  complete?: ReceiptCallback,
): Response {
  if (!result.ok) return result;
  const wire = complete ? sha512.create() : undefined;
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let salt: Uint8Array | undefined;
  let streamId: string | undefined;
  const open = async (raw: string, kind: 1 | 2 | 3 | 4, seq: number) => {
    const outer = object(JSON.parse(raw));
    const field = [
      '',
      'encrypted_response',
      'encrypted_event',
      'encrypted_end',
      'encrypted_abort',
    ][kind];
    if (stream && typeof outer.id === 'string' && !outer.id.trim())
      delete outer.id;
    validateV4OuterEnvelope(outer, [field], stream);
    const blob = decode(outer[field]);
    if (blob.length < 32 || seq >= 0xffffffff) return invalid();
    const prefix = blob.slice(0, 16);
    if (salt && bytesToHex(prefix) !== bytesToHex(salt)) return invalid();
    salt = prefix;
    const suffix = concatBytes(zero, bundle.slice(0, 1), id, prefix);
    const key = await ctx.Export(
      concatBytes(utf8ToBytes('nearai-e2ee-response-key-v4'), suffix),
      32,
    );
    const nonce = await ctx.Export(
      concatBytes(utf8ToBytes('nearai-e2ee-response-nonce-v4'), suffix),
      12,
    );
    const counter = new Uint8Array(8);
    new DataView(counter.buffer).setBigUint64(0, BigInt(seq));
    for (let i = 0; i < 8; i++) nonce[i + 4] ^= counter[i];
    const aad = concatBytes(
      utf8ToBytes(E2EE_V4_RESPONSE_DOMAIN),
      bundle,
      zero,
      id,
      zero,
      prefix,
      zero,
      utf8ToBytes(path),
      zero,
      flag,
      zero,
      Uint8Array.of(kind),
      zero,
      counter,
      Uint8Array.of(Number(kind !== 2)),
    );
    const plain = gcm(key, nonce, aad).decrypt(blob.subarray(16));
    const value = object(
      JSON.parse(decoder.decode(decodeE2eeV4ResponseFrame(plain, field))),
    );
    if (!stream && outer.id != null && outer.id !== value.id) return invalid();
    if (stream) {
      const id = checkPQStreamId(streamId, value, outer, kind === 2);
      if (id && !streamId) {
        if (!/^[-a-zA-Z0-9_.:]{1,255}$/.test(id) || id === '.' || id === '..')
          return invalid();
        release = reserve?.(id);
      }
      streamId = id;
    }
    return value;
  };

  let release: (() => void) | undefined;
  const reader = result.body?.getReader();
  if (!reader) return invalid();
  async function* read(reader: ReadableStreamDefaultReader<Uint8Array>) {
    let count = 0;
    let value: SecureChatJsonObject | undefined;
    let pending = '',
      ended = false,
      done = false,
      size = 0;
    try {
      for (;;) {
        const chunk = await reader.read();
        if (chunk.done) break;
        size += chunk.value.length;
        if (size > 64 * 1024 * 1024) return invalid();
        wire?.update(chunk.value);
        pending += decoder.decode(chunk.value, { stream: true });
        if (!stream) continue;
        const split = takeCompleteSseRecords(pending);
        pending = split.pending;
        for (const record of split.records) {
          const data = pqStreamData(record.value);
          if (!data) continue;
          if (done) return invalid();
          if (ended) {
            if (data !== '[DONE]') return invalid();
            done = true;
            continue;
          }
          const outer = object(JSON.parse(data));
          const abort = 'encrypted_abort' in outer;
          if (abort || 'encrypted_end' in outer) {
            const end = await open(data, abort ? 4 : 3, count);
            if (
              end.chunk_count !== count ||
              Object.keys(end).length !== 1 + Number(abort)
            )
              return invalid();
            if (abort) {
              object(end.error);
              throw new ApiError({
                code: 'api.stream_aborted',
                details: {
                  providerErrorCode: 'encrypted_abort',
                  providerMessage: 'Encrypted stream aborted',
                  providerErrorType: 'stream_error',
                },
              });
            }
            ended = true;
          } else {
            const event = await open(data, 2, count);
            count++;
            yield utf8ToBytes('data: ' + JSON.stringify(event) + '\n\n');
          }
        }
      }
      pending += decoder.decode();
      if (stream) {
        if (pending || !done || !count) return invalid();
      } else value = await open(pending, 1, 0);
    } catch (error) {
      await reader.cancel().catch(() => {});
      if (
        error instanceof ApiError ||
        error instanceof VerificationError ||
        signal?.aborted
      )
        throw error;
      throw new VerificationError(
        { code: 'e2ee.decryption_failed', details: { field: 'response' } },
        { cause: error },
      );
    } finally {
      release?.();
      reader.releaseLock();
    }
    if (path === '/v1/embeddings') embeddingReceiptId(value);
    if (path === '/v1/images/generations') imageReceiptId(value);
    const lookup = stream ? streamId : value?.id;
    if (
      lookup != null &&
      (typeof lookup !== 'string' ||
        !/^[-a-zA-Z0-9_.:]{1,255}$/.test(lookup) ||
        lookup === '.' ||
        lookup === '..')
    )
      return invalid();
    if (lookup && wire) complete?.(lookup, wire.digest());
    yield utf8ToBytes(stream ? 'data: [DONE]\n\n' : JSON.stringify(value));
  }

  const events = read(reader);
  const headers = new Headers({
    'content-type': stream ? 'text/event-stream' : 'application/json',
  });
  const status = result.headers.get('x-receipt-status');
  if (status) headers.set('x-receipt-status', status);
  return new Response(
    new ReadableStream({
      async pull(controller) {
        const next = await events.next();
        if (next.done) controller.close();
        else controller.enqueue(next.value);
      },
      async cancel(reason) {
        await reader.cancel(reason).catch(() => {});
        await events.return(undefined);
      },
    }),
    { headers, status: result.status },
  );
}

export async function lookupPQReceipt(
  get: (route: string) => Promise<Response>,
  record: PQRecord,
  signal?: AbortSignal,
): Promise<SecureChatJsonObject> {
  for (let attempt = 0; attempt < 3; attempt++) {
    if (attempt)
      await new Promise((resolve) => setTimeout(resolve, 50 * attempt));
    signal?.throwIfAborted();
    let response: Response;
    try {
      response = await get(
        `signature/${record.id}?signing_algo=${record.algorithm}`,
      );
    } catch (error) {
      signal?.throwIfAborted();
      if (
        error instanceof VerificationError ||
        (error instanceof ApiError &&
          (!error.retryable ||
            error.failure.code !== 'api.http_status' ||
            ![404, 408, 429, 500, 502, 503, 504].includes(
              error.failure.details.status,
            )))
      )
        throw error;
      continue;
    }

    const allowRetry = response.headers.get('x-should-retry') !== 'false';
    if (!response.ok) {
      await response.body?.cancel().catch(() => {});
      if (
        allowRetry &&
        [404, 408, 429, 500, 502, 503, 504].includes(response.status)
      )
        continue;
      throw new ApiError({
        code: 'api.http_status',
        details: { resource: 'completion_signature', status: response.status },
        retryable: false,
      });
    }

    let receipt: SecureChatJsonObject;
    try {
      receipt = JSON.parse(await readMetadata(response));
    } catch (error) {
      signal?.throwIfAborted();
      if (error instanceof MetadataReadError) {
        if (!allowRetry) break;
        continue;
      }
      throw new VerificationError({
        code: 'signature.invalid',
        details: { signingAlgo: record.algorithm },
      });
    }
    if (
      (receipt?.status === 'unavailable' &&
        [
          'signature',
          'text',
          'signing_address',
          'signing_algo',
          'signature_kind',
        ].every((key) => !(key in receipt))) ||
      v.is(CloudApiUnavailableSignatureResponseSchema, receipt as unknown)
    ) {
      if (!allowRetry) break;
      continue;
    }
    if (receipt?.signature_kind !== 'provider_tee')
      throw new VerificationError({
        code: 'signature.invalid',
        details: { signingAlgo: record.algorithm },
      });
    verifyPQReceipt(record, receipt);
    return receipt;
  }
  throw new ApiError({
    code: 'api.completion_signature_unavailable',
    details: {
      providerErrorCode: 'receipt_unavailable',
      providerMessage: 'Model receipt unavailable',
    },
  });
}
