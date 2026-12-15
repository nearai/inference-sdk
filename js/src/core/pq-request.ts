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
import { AEAD_AES_256_GCM, CipherSuite, KDF_HKDF_SHA256 } from 'hpke';
import type { E2eeV4EndpointPath } from '../types/e2ee';
import type { SecureChatJsonObject } from '../types/inference-client';
import { VerificationError } from '../utils/errors';
import { getSseRecordData, takeCompleteSseRecords } from '../utils/sse';
import {
  decodeE2eeV4ResponseFrame,
  encodeE2eeV4RequestFrame,
  E2EE_V4_REQUEST_DOMAIN,
  E2EE_V4_RESPONSE_DOMAIN,
  E2EE_V4_SUPPORTED_ENDPOINTS,
  validateV4OuterEnvelope,
} from './e2ee-v4';
import { type PQModelBinding, verifyPQModelBinding } from './pq-v4';

export type PQRequestOptions = {
  baseUrl: string;
  apiKey: string;
  algorithm: PQModelBinding['algorithm'];
  tls?: Uint8Array;
  /** Reuse this options object for cached evidence. Zero disables caching. */
  attestationCacheTtlMs?: number;
  /** Authenticate the quote, enforce TEE policy, and return its report data. */
  verifyQuote: (report: SecureChatJsonObject) => Promise<Uint8Array>;
  fetch?: typeof globalThis.fetch;
  signal?: AbortSignal;
};

// Cache only evidence. Reapply the caller's current policy on every use.
const evidenceCache = new WeakMap<
  PQRequestOptions,
  {
    scope: string;
    started: number;
    challenge: Uint8Array;
    evidence: string;
  }
>();

function invalid(): never {
  throw new VerificationError({
    code: 'e2ee.decryption_failed',
    details: { field: 'pq_v4' },
  });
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

/** Return one JSON object or the ordered SSE events after verifying the receipt. */
export async function pqRequest(
  options: PQRequestOptions,
  path: E2eeV4EndpointPath,
  payload: SecureChatJsonObject,
): Promise<SecureChatJsonObject[]> {
  const { algorithm, apiKey, baseUrl, verifyQuote, signal } = options;
  const transport = options.fetch ?? globalThis.fetch.bind(globalThis);
  const raw = JSON.stringify(payload);
  const input = object(JSON.parse(raw));
  const model = input.model;
  const stream = input.stream === undefined ? false : input.stream;
  const streamingPath =
    path === '/v1/chat/completions' || path === '/v1/completions';
  if (
    !E2EE_V4_SUPPORTED_ENDPOINTS.includes(path) ||
    !['ml-dsa-65', 'ml-dsa-87'].includes(algorithm) ||
    typeof model !== 'string' ||
    typeof stream !== 'boolean' ||
    (!streamingPath && input.stream !== undefined)
  )
    return invalid();

  const send = async (route: string, init: RequestInit = {}) => {
    const headers = new Headers(init.headers);
    headers.set('Authorization', `Bearer ${apiKey}`);
    const response = await transport(new URL(route, baseUrl), {
      ...init,
      headers,
      signal,
      redirect: 'error',
    });
    if (!response.ok) {
      if (init.method === 'POST') evidenceCache.delete(options);
      throw new Error(`PQ request failed with status ${response.status}`);
    }
    return response;
  };
  const tls = options.tls?.slice();
  const scope = JSON.stringify([
    baseUrl,
    model,
    algorithm,
    tls && bytesToHex(tls),
  ]);
  const ttl = options.attestationCacheTtlMs ?? 3_600_000;
  const started = performance.now();
  const cached = evidenceCache.get(options);
  let entry = cached;
  if (!entry || entry.scope !== scope || !(started - entry.started < ttl)) {
    const challenge = globalThis.crypto.getRandomValues(new Uint8Array(32));
    const query = new URLSearchParams({
      model,
      signing_algo: algorithm,
      key_mode: 'ephemeral',
      nonce: bytesToHex(challenge),
    });
    if (tls) query.set('include_tls_fingerprint', 'true');
    const evidence = await (
      await send(`/v1/attestation/report?${query}`)
    ).text();
    entry = { scope, started, challenge, evidence };
  }

  const { challenge } = entry;
  const evidence = object(JSON.parse(entry.evidence));
  const report =
    evidence.model_attestations === undefined
      ? evidence
      : Array.isArray(evidence.model_attestations)
        ? object(evidence.model_attestations[0])
        : invalid();
  if (
    report.signing_algo !== algorithm ||
    report.model_name !== model ||
    report.key_mode !== 'ephemeral'
  )
    return invalid();
  const encryption = decode(report.encryption_public_key);
  const signing = decode(report.signing_public_key);
  const address = digest(signing);
  if (report.signing_address !== address) return invalid();
  const pin = verifyPQModelBinding({
    model,
    algorithm,
    signing,
    encryption,
    nonce: challenge,
    tls,
    reportData: await verifyQuote(report),
  });

  if (ttl > 0 && entry !== cached) evidenceCache.set(options, entry);

  const bundle = hexToBytes(pin);
  const id = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const flag = Uint8Array.of(Number(stream));
  const frame = encodeE2eeV4RequestFrame({
    requestNonce: id,
    clientUnixSecs: Math.floor(Date.now() / 1000),
    innerJsonBytes: utf8ToBytes(raw),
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
  const result = await send(path, {
    method: 'POST',
    body,
    headers: {
      'Content-Type': 'application/json',
      'X-Encryption-Version': '4',
      'X-Signing-Algo': algorithm,
      'X-Model-Pub-Key': pin,
      'X-Key-Mode': 'ephemeral',
      'X-No-Aliasing': 'true',
    },
  });
  const wire = new Uint8Array(await result.arrayBuffer());
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let salt: Uint8Array | undefined;
  const open = async (raw: string, kind: 1 | 2 | 3, seq: number) => {
    const outer = object(JSON.parse(raw));
    const field = [
      '',
      'encrypted_response',
      'encrypted_event',
      'encrypted_end',
    ][kind];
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
    return object(
      JSON.parse(decoder.decode(decodeE2eeV4ResponseFrame(plain, field))),
    );
  };

  const values: SecureChatJsonObject[] = [];
  if (stream) {
    const { records, pending } = takeCompleteSseRecords(
      decoder.decode(wire),
      true,
    );
    const data = records
      .map((record) => getSseRecordData(record.value))
      .filter(Boolean);
    if (pending || data.length < 3 || data.pop() !== '[DONE]') return invalid();
    const terminal = data.pop();
    if (!terminal) return invalid();
    for (const event of data) values.push(await open(event, 2, values.length));
    const end = await open(terminal, 3, values.length);
    if (end.chunk_count !== values.length || Object.keys(end).length !== 1)
      return invalid();
  } else {
    values.push(await open(decoder.decode(wire), 1, 0));
  }

  const lookup = values[0].id;
  if (typeof lookup !== 'string' || !/^[a-zA-Z0-9_-]+$/.test(lookup))
    return invalid();
  const receipt = object(
    await (
      await send(`/v1/signature/${lookup}?signing_algo=${algorithm}`)
    ).json(),
  );
  const text = JSON.stringify([
    'nearai-e2ee-receipt-v1',
    algorithm,
    address,
    pin.slice(2),
    bytesToHex(id),
    path,
    model,
    stream,
    'success',
    digest(utf8ToBytes(body)),
    digest(wire),
  ]);
  const signer = algorithm === 'ml-dsa-65' ? ml_dsa65 : ml_dsa87;
  if (
    receipt.signing_algo !== algorithm ||
    receipt.signing_address !== address ||
    receipt.text !== text ||
    !signer.verify(decode(receipt.signature), utf8ToBytes(text), signing)
  )
    return invalid();
  return values;
}
