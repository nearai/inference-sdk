import { Buffer } from 'buffer';
import {
  createLocalJWKSet,
  errors,
  type JWTVerifyGetKey,
  jwtVerify,
} from 'jose';
import {
  decodeNrasOverallAttestationClaims,
  decodeNrasOverallAttestationJwt,
  decodeNvidiaJwks,
  decodeNvidiaPayloadNonce,
} from '../boundaries/nvidia';
import {
  fetchMaterial,
  retryVerification,
  VerificationHttpError,
} from '../transport/verification';
import type { GpuCollateral } from '../types/collateral';
import type {
  CreateDefaultNvidiaGpuVerifierParams,
  NvidiaGpuVerifier,
} from '../types/verification';
import { validateVerifierUrl } from '../utils/common';
import { NVIDIA_GPU_VERIFIER_API_URL } from '../utils/consts';
import type { VerificationFailure } from '../utils/errors';
import {
  inputError,
  isVerificationError,
  VerificationError,
  wrapVerificationError,
} from '../utils/errors';
import { VerifiedCache } from './verified-cache';

type NvidiaJwksResolver = ReturnType<typeof createLocalJWKSet>;
type NvidiaJwtFailureReason = Extract<
  VerificationFailure,
  {
    code: 'gpu.jwt_verification_failed';
  }
>['details']['reason'];

const NVIDIA_ISSUER = 'https://nras.attestation.nvidia.com';
const NVIDIA_JWKS_URL = `${NVIDIA_ISSUER}/.well-known/jwks.json`;

/**
 * Use NVIDIA's signed verdict through NRAS or a forwarding proxy. The JWT
 * remains bound to the submitted payload nonce. A custom JWKS URL must be a
 * trusted source of NVIDIA's public keys; it does not change the expected issuer.
 * Model verification separately binds that payload nonce to the client nonce.
 */
export function createDefaultNvidiaGpuVerifier({
  nrasUrl,
  jwksUrl,
}: CreateDefaultNvidiaGpuVerifierParams = {}): NvidiaGpuVerifier {
  const sources = { nrasUrl, jwksUrl };
  const signingKeys = new VerifiedCache<NvidiaJwksResolver>();
  return async (payload) => {
    await requestNras(payload, sources, signingKeys);
  };
}

export async function verifyNvidiaPayload(
  payload: string,
  verifier: NvidiaGpuVerifier,
) {
  try {
    await verifier(payload);
  } catch (cause) {
    throw wrapVerificationError(
      {
        code: 'gpu.attestation_rejected',
        details: { source: 'custom_verifier' },
      },
      cause,
    );
  }
}

export async function fetchNvidiaCollateral(
  requestPayload: string,
  nonce: string,
  sources: CreateDefaultNvidiaGpuVerifierParams,
): Promise<GpuCollateral> {
  const { token, keys } = await requestNras(
    requestPayload,
    sources,
    undefined,
    nonce,
  );
  return {
    kind: 'nvidia',
    requestPayload,
    attestationJwt: token,
    trustedJwks: decodeNvidiaJwks(keys.jwks()),
  };
}

/**
 * Verify NRAS's overall EAT JWT using NVIDIA's public JWKS. Only ES384 is
 * accepted, matching NVIDIA's remote verifier. Detached device claims are not
 * consumed here; the signed overall result is the SDK's GPU verdict.
 */
async function requestNras(
  nvidiaPayload: string,
  {
    nrasUrl = NVIDIA_GPU_VERIFIER_API_URL,
    jwksUrl = NVIDIA_JWKS_URL,
  }: CreateDefaultNvidiaGpuVerifierParams,
  signingKeys = new VerifiedCache<NvidiaJwksResolver>(),
  clientNonce?: string,
) {
  validateVerifierUrl(nrasUrl, 'nrasUrl', 'endpoint');
  validateVerifierUrl(jwksUrl, 'jwksUrl', 'endpoint');
  const nonce = clientNonce ?? decodeNvidiaPayloadNonce(nvidiaPayload);
  const cached = signingKeys.peek(jwksUrl);
  const loadKeys = () =>
    signingKeys.get(jwksUrl, () => fetchNvidiaJwks(jwksUrl));
  const [token, initial] = await Promise.all([
    fetchNrasToken(nvidiaPayload, nrasUrl),
    cached ?? loadKeys(),
  ]);
  let jwks = initial;
  await verifyNrasJwt(
    token,
    async (header, signature) => {
      if (
        initial.expiresAt <= performance.now() ||
        !initial.value.jwks().keys.some((key) => key.kid === header.kid)
      ) {
        signingKeys.evict(initial);
        jwks = await loadKeys();
      }
      return jwks.value(header, signature);
    },
    nonce,
  );
  if (jwks !== cached) signingKeys.remember(jwks);
  return { token, keys: jwks.value };
}

export function localGpuVerifier(
  collateral?: GpuCollateral,
): NvidiaGpuVerifier {
  return async (payload) => {
    if (collateral?.kind !== 'nvidia' || collateral.requestPayload !== payload)
      throw inputError({
        field: 'collateral.gpu',
        reason: 'invalid_collateral',
      });
    await verifyNrasJwt(
      collateral.attestationJwt,
      createLocalJWKSet(decodeNvidiaJwks(collateral.trustedJwks)),
      decodeNvidiaPayloadNonce(payload),
    );
  };
}

async function verifyNrasJwt(
  token: string,
  jwks: JWTVerifyGetKey,
  nonce: string,
): Promise<void> {
  let payload: unknown;
  try {
    const verified = await jwtVerify(
      token,
      (header, signature) => {
        if (typeof header.kid !== 'string' || !header.kid)
          throw jwtFailure('key_not_found');
        return jwks(header, signature);
      },
      {
        algorithms: ['ES384'],
        issuer: NVIDIA_ISSUER,
        requiredClaims: ['exp', 'nbf', 'iat'],
      },
    );
    payload = verified.payload;
  } catch (cause) {
    throw jwtVerificationError(cause);
  }

  const claims = decodeNrasOverallAttestationClaims(payload);
  if (claims.iat > Date.now() / 1000) throw jwtFailure('not_yet_valid');
  const expectedNonce = nonce.replace(/^0x/i, '');
  if (
    !Buffer.from(claims.eat_nonce, 'hex').equals(
      Buffer.from(expectedNonce, 'hex'),
    )
  ) {
    throw jwtFailure('nonce_mismatch');
  }
  if (claims['x-nvidia-overall-att-result']) {
    return;
  }
  throw new VerificationError({
    code: 'gpu.attestation_rejected',
    details: { source: 'nras' },
  });
}

function jwtVerificationError(cause: unknown): VerificationError {
  if (isVerificationError(cause)) return cause;
  if (cause instanceof errors.JWTExpired) return jwtFailure('expired', cause);
  if (cause instanceof errors.JWTClaimValidationFailed) {
    const tooEarly = cause.claim === 'nbf' && cause.reason === 'check_failed';
    return jwtFailure(tooEarly ? 'not_yet_valid' : 'invalid_claims', cause);
  }
  if (cause instanceof errors.JWTInvalid || cause instanceof errors.JWSInvalid)
    return jwtFailure('invalid_claims', cause);
  if (cause instanceof errors.JWKSNoMatchingKey)
    return jwtFailure('key_not_found', cause);
  if (cause instanceof errors.JOSEAlgNotAllowed)
    return jwtFailure('unsupported_algorithm', cause);
  return jwtFailure('invalid_signature', cause);
}

async function fetchNvidiaJson(
  url: string,
  payload?: string,
): Promise<unknown> {
  const code =
    payload === undefined
      ? 'gpu.jwks_request_failed'
      : 'gpu.nras_request_failed';
  let bytes: Uint8Array;
  try {
    const { body } = await retryVerification((signal) =>
      fetchMaterial(
        url,
        signal,
        payload === undefined
          ? { redirect: 'error' }
          : { method: 'POST', body: payload, redirect: 'error' },
      ),
    );
    bytes = body;
  } catch (cause) {
    if (cause instanceof VerificationHttpError) {
      throw new VerificationError({
        code,
        details: { reason: 'http_status', status: cause.status },
        retryable: cause.retryable,
      });
    }
    throw new VerificationError(
      { code, details: { reason: 'transport' }, retryable: true },
      { cause },
    );
  }
  try {
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch (cause) {
    throw new VerificationError(
      {
        code: 'gpu.nras_response_invalid',
        details: {
          reason: payload === undefined ? 'invalid_jwks' : 'invalid_json',
        },
      },
      { cause },
    );
  }
}

async function fetchNrasToken(
  nvidiaPayload: string,
  nrasUrl: string,
): Promise<string> {
  return decodeNrasOverallAttestationJwt(
    await fetchNvidiaJson(nrasUrl, nvidiaPayload),
  );
}

async function fetchNvidiaJwks(jwksUrl: string): Promise<NvidiaJwksResolver> {
  const keys = decodeNvidiaJwks(await fetchNvidiaJson(jwksUrl));
  try {
    return createLocalJWKSet(keys);
  } catch (cause) {
    throw new VerificationError(
      {
        code: 'gpu.nras_response_invalid',
        details: { reason: 'invalid_jwks' },
      },
      { cause },
    );
  }
}

function jwtFailure(
  reason: NvidiaJwtFailureReason,
  cause?: unknown,
): VerificationError {
  return new VerificationError(
    {
      code: 'gpu.jwt_verification_failed',
      details: { reason },
    },
    cause === undefined ? undefined : { cause },
  );
}
