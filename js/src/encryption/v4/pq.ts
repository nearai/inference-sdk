import { gcm } from '@noble/ciphers/aes.js';
import {
  bytesToHex,
  concatBytes,
  hexToBytes,
  utf8ToBytes,
} from '@noble/hashes/utils.js';
import { KEM_MLKEM768_X25519 } from '@panva/hpke-noble';
import {
  AEAD_AES_256_GCM,
  CipherSuite,
  KDF_HKDF_SHA256,
  type SenderContext,
} from 'hpke';
import type { E2eeV4EndpointPath } from '../../types/e2ee';
import type { JsonObject } from '../../types/shared';
import { hexToBuffer } from '../../utils/common';
import {
  decryptionFailed,
  invalidInput,
  VerificationError,
} from '../../utils/errors';
import type { PqModelKey } from '../model-key';
import { modelKeyPin } from '../pq-model-key';
import { decodeE2eeV4ResponseFrame, encodeE2eeV4RequestFrame } from './frames';
import {
  E2EE_V4_FRAME_KIND_STREAM_EVENT,
  E2EE_V4_REQUEST_DOMAIN,
  E2EE_V4_RESPONSE_DOMAIN,
  E2EE_V4_RESPONSE_KEY_DOMAIN,
  type OpenV4Frame,
  STREAM_ENDPOINTS,
} from './protocol';

const zero = Uint8Array.of(0);

export async function preparePqEnvelope(
  key: PqModelKey,
  path: E2eeV4EndpointPath,
  input: JsonObject,
  raw: Uint8Array,
) {
  const { model, stream = false } = input;
  if (
    typeof model !== 'string' ||
    !model.trim() ||
    typeof stream !== 'boolean' ||
    (!STREAM_ENDPOINTS.has(path) && input.stream !== undefined)
  )
    throw invalidInput({
      field: 'request body',
      reason: 'unsupported_value',
      expected: 'a model and an optional stream flag on streaming endpoints',
    });
  if (!key.encryptionPublicKey || !key.publicKey)
    throw invalidInput({
      field: 'modelKey',
      reason: 'unsupported_value',
      expected: 'ML-DSA and X-Wing public keys',
    });
  const algorithm = key.signingAlgo;
  const encryption = hexToBuffer(
    key.encryptionPublicKey,
    'modelKey.encryptionPublicKey',
  );
  const signing = hexToBuffer(key.publicKey, 'modelKey.publicKey');
  const pin = modelKeyPin({ algorithm, model, encryption, signing });
  if (key.modelKeyId !== undefined && key.modelKeyId !== pin)
    throw new VerificationError({ code: 'binding.model_public_key_mismatch' });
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
  const body = {
    model,
    encrypted_request: bytesToHex(concatBytes(encapsulatedSecret, sealed)),
    ...(streamingPath ? { stream } : {}),
  };

  return {
    body,
    pin,
    requestNonce: id.slice(),
    open: responseOpener({ ctx, bundle, id, path, flag }),
  };
}

type PqResponseContext = {
  ctx: SenderContext;
  bundle: Uint8Array;
  id: Uint8Array;
  path: E2eeV4EndpointPath;
  flag: Uint8Array;
};

function responseOpener({
  ctx,
  bundle,
  id,
  path,
  flag,
}: PqResponseContext): OpenV4Frame {
  return async ({
    field,
    ciphertext,
    frameKind: kind,
    chunkSeq: seq,
    expectedResponseSalt,
  }) => {
    try {
      const blob = hexToBytes(ciphertext);
      if (blob.length < 32 || seq >= 0xffffffff) throw decryptionFailed(field);
      const prefix = blob.slice(0, 16);
      if (
        expectedResponseSalt &&
        bytesToHex(prefix) !== bytesToHex(expectedResponseSalt)
      )
        throw decryptionFailed(field);
      const suffix = concatBytes(zero, bundle.slice(0, 1), id, prefix);
      const key = await ctx.Export(
        concatBytes(utf8ToBytes(E2EE_V4_RESPONSE_KEY_DOMAIN), suffix),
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
        Uint8Array.of(Number(kind !== E2EE_V4_FRAME_KIND_STREAM_EVENT)),
      );
      const plain = gcm(key, nonce, aad).decrypt(blob.subarray(16));

      const rawText = new TextDecoder('utf-8', { fatal: true }).decode(
        decodeE2eeV4ResponseFrame(plain, field),
      );
      const payload = JSON.parse(rawText);
      if (!payload || typeof payload !== 'object' || Array.isArray(payload))
        throw decryptionFailed(field);
      // Keepalive chunks may carry a blank ID before the first completion event.
      if (
        kind === E2EE_V4_FRAME_KIND_STREAM_EVENT &&
        typeof payload.id === 'string' &&
        !payload.id.trim()
      ) {
        delete payload.id;
        return {
          rawText: JSON.stringify(payload),
          payload,
          responseSalt: prefix,
        };
      }
      if (payload.id != null && !validReceiptId(payload.id))
        throw decryptionFailed('id');
      return { rawText, payload, responseSalt: prefix };
    } catch (cause) {
      throw new VerificationError(
        { code: 'e2ee.decryption_failed', details: { field } },
        { cause },
      );
    }
  };
}

function validReceiptId(id: unknown) {
  return (
    typeof id === 'string' &&
    /^[-a-zA-Z0-9_.:]{1,255}$/.test(id) &&
    id !== '.' &&
    id !== '..'
  );
}
