import type { GpuCollateral } from '../types/collateral';
import { Buffer } from 'buffer';
import {
  createLocalJWKSet,
  errors,
  jwtVerify,
  type JWTVerifyGetKey,
} from 'jose';
import {
  decodeNrasOverallAttestationClaims,
  decodeNrasOverallAttestationJwt,
  decodeNvidiaJwks,
  decodeNvidiaPayloadNonce,
} from '../boundaries/nvidia';
import { fetchVerification, VERIFICATION_TIMEOUT_MS } from '../core/retry';
import type {
  CreateGpuEvidenceVerifierParams,
  GpuEvidenceVerifier,
} from '../types/verification';
import { NVIDIA_GPU_VERIFIER_API_URL } from './consts';
import { inputError, isVerificationError, VerificationError } from './errors';
import type { VerificationFailure } from './errors';
import { VerifiedCache } from './verified-cache';

type NvidiaJwksResolver = ReturnType<typeof createLocalJWKSet>;
type NvidiaJwtFailureReason = Extract<
  VerificationFailure,
  {
    code: 'gpu.jwt_verification_failed';
  }
>['details']['reason'];

const signingKeys = new VerifiedCache<NvidiaJwksResolver>();
const NVIDIA_ISSUER = 'https://nras.attestation.nvidia.com';
const NVIDIA_JWKS_URL = `${NVIDIA_ISSUER}/.well-known/jwks.json`;

/**
 * Use NVIDIA's signed verdict through NRAS or a forwarding proxy. The JWT
 * remains bound to the submitted payload nonce. A custom JWKS URL must be a
 * trusted source of NVIDIA's public keys; it does not change the expected issuer.
 * Model verification separately binds that payload nonce to the client nonce.
 */
export function createGpuEvidenceVerifier({
  nrasUrl = NVIDIA_GPU_VERIFIER_API_URL,
  jwksUrl = NVIDIA_JWKS_URL,
}: CreateGpuEvidenceVerifierParams = {}): GpuEvidenceVerifier {
  return async (nvidiaPayload) =>
    nvidiaNrasVerifier({
      nvidiaPayload,
      nonce: decodeNvidiaPayloadNonce(nvidiaPayload),
      nrasUrl,
      jwksUrl,
    });
}

type NvidiaNrasVerifierParams = {
  nvidiaPayload: string;
  nonce: string;
  nrasUrl: string;
  jwksUrl: string;
};

/**
 * Verify NRAS's overall EAT JWT using NVIDIA's public JWKS. Only ES384 is
 * accepted, matching NVIDIA's remote verifier. Detached device claims are not
 * consumed here; the signed overall result is the SDK's GPU verdict.
 */
async function nvidiaNrasVerifier({
  nvidiaPayload,
  nonce,
  nrasUrl,
  jwksUrl,
}: NvidiaNrasVerifierParams): Promise<void> {
  const pending = new AbortController();
  const signal = AbortSignal.any([
    pending.signal,
    AbortSignal.timeout(VERIFICATION_TIMEOUT_MS),
  ]);
  const cached = signingKeys.peek(jwksUrl);
  const loadKeys = () =>
    signingKeys.get(jwksUrl, () => fetchNvidiaJwks(jwksUrl));
  const [token, initial] = await Promise.all([
    fetchNrasToken(nvidiaPayload, nrasUrl, signal),
    cached ?? loadKeys(),
  ]).finally(() => pending.abort());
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
}

export function localGpuVerifier(
  collateral?: GpuCollateral,
): GpuEvidenceVerifier {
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
    if (isVerificationError(cause)) throw cause;
    if (cause instanceof errors.JWTExpired) throw jwtFailure('expired', cause);
    if (cause instanceof errors.JWTClaimValidationFailed) {
      throw jwtFailure(
        cause.claim === 'nbf' && cause.reason === 'check_failed'
          ? 'not_yet_valid'
          : 'invalid_claims',
        cause,
      );
    }
    if (cause instanceof errors.JWTInvalid)
      throw jwtFailure('invalid_claims', cause);
    if (cause instanceof errors.JWKSNoMatchingKey)
      throw jwtFailure('key_not_found', cause);
    if (cause instanceof errors.JOSEAlgNotAllowed)
      throw jwtFailure('unsupported_algorithm', cause);
    throw jwtFailure('invalid_signature', cause);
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

async function fetchNrasToken(
  nvidiaPayload: string,
  nrasUrl: string,
  signal: AbortSignal,
): Promise<string> {
  const raw = await fetchNvidiaJson(nrasUrl, signal, nvidiaPayload);
  return decodeNrasOverallAttestationJwt(raw);
}

async function fetchNvidiaJwks(jwksUrl: string): Promise<NvidiaJwksResolver> {
  // Shared downloads and key rotation must outlive an individual NRAS request.
  const raw = await fetchNvidiaJson(
    jwksUrl,
    AbortSignal.timeout(VERIFICATION_TIMEOUT_MS),
  );
  try {
    return createLocalJWKSet(decodeNvidiaJwks(raw));
  } catch (cause) {
    throw invalidNrasResponse('invalid_jwks', cause);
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

async function fetchNvidiaJson(
  url: string,
  signal: AbortSignal,
  body?: string,
): Promise<unknown> {
  const code =
    body === undefined ? 'gpu.jwks_request_failed' : 'gpu.nras_request_failed';
  let text: string;
  try {
    const response = await fetchVerification(url, signal, body);
    if (!response.ok) {
      throw new VerificationError({
        code,
        details: { reason: 'http_status', status: response.status },
        retryable: isRetryableNrasStatus(response.status),
      });
    }
    text = await response.text();
  } catch (cause) {
    if (isVerificationError(cause)) throw cause;
    throw new VerificationError(
      { code, details: { reason: 'transport' }, retryable: true },
      { cause },
    );
  }
  try {
    return JSON.parse(text);
  } catch (cause) {
    throw invalidNrasResponse(
      body === undefined ? 'invalid_jwks' : 'invalid_json',
      cause,
    );
  }
}

function invalidNrasResponse(
  reason: 'invalid_json' | 'invalid_jwks',
  cause?: unknown,
): VerificationError {
  return new VerificationError(
    {
      code: 'gpu.nras_response_invalid',
      details: { reason },
    },
    cause === undefined ? undefined : { cause },
  );
}

function isRetryableNrasStatus(status: number): boolean {
  return status === 408 || status === 429 || status >= 500;
}
