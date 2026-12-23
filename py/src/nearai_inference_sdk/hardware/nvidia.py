"""Default NVIDIA NRAS evidence adapter."""

from __future__ import annotations

import json

import aiohttp
import jwt
from pydantic import ValidationError

from ..schemas import (
    NvidiaPayloadNonceSchema,
    _NrasOverallAttestationJwtClaimsSchema,
    _NrasResponseSchema,
    _NvidiaJwksSchema,
)
from ..transport.retry import should_retry_material
from ..transport.verification import FetchResponse, fetch_material
from ..types.collateral import GpuCollateral
from ..types.verification import NvidiaGpuVerifier
from ..utils.common import (
    gather_cancel_on_error,
    require_byte_length,
    validate_verifier_url,
)
from ..utils.consts import NVIDIA_GPU_VERIFIER_API_URL
from ..utils.errors import verification_failure
from .verified_cache import Download, VerifiedCache

type _SigningKeys = tuple[jwt.PyJWKSet, dict[str, object]]

NVIDIA_ISSUER = 'https://nras.attestation.nvidia.com'
NVIDIA_JWKS_URL = f'{NVIDIA_ISSUER}/.well-known/jwks.json'


def create_default_nvidia_gpu_verifier(
    nras_url: str = NVIDIA_GPU_VERIFIER_API_URL,
    jwks_url: str = NVIDIA_JWKS_URL,
) -> NvidiaGpuVerifier:
    """Create the NVIDIA verifier with NRAS and signing-key URLs.

    The issuer remains NVIDIA. The JWKS endpoint supplies trusted signing keys;
    configure only a trusted source. The returned verifier binds the signed
    verdict to the payload nonce; callers must bind that nonce to their request,
    as verify_model_attestation does.
    """

    cache = VerifiedCache[str, _SigningKeys]()

    async def verify_evidence(payload: str) -> None:
        validate_verifier_url(nras_url, 'nras_url', allow_query=True)
        validate_verifier_url(jwks_url, 'jwks_url', allow_query=True)
        nonce = decode_nvidia_payload_nonce(payload)
        await verify_nvidia_nras(payload, nonce, nras_url, jwks_url, cache)

    return verify_evidence


def decode_nvidia_payload_nonce(payload: str) -> str:
    """Decode GPU evidence and require a 32-byte hexadecimal nonce."""

    try:
        parsed = NvidiaPayloadNonceSchema.model_validate_json(payload)
    except ValidationError as error:
        reason = (
            'invalid_json'
            if error.errors(include_url=False)[0]['type'] == 'json_invalid'
            else 'nonce_missing'
        )
        raise verification_failure(
            'gpu.payload_invalid', {'reason': reason}, cause=error
        ) from error
    require_byte_length(parsed.nonce, 32, 'nvidia_payload.nonce')
    return parsed.nonce


async def fetch_nvidia_collateral(
    payload: str, nonce: str, nras_url: str, jwks_url: str
) -> GpuCollateral:
    validate_verifier_url(nras_url, 'nras_url', allow_query=True)
    validate_verifier_url(jwks_url, 'jwks_url', allow_query=True)
    return await verify_nvidia_nras(payload, nonce, nras_url, jwks_url, VerifiedCache())


async def verify_nvidia_nras(
    nvidia_payload: str,
    nonce: str,
    nras_url: str,
    jwks_url: str,
    cache: VerifiedCache[str, _SigningKeys],
) -> GpuCollateral:
    """Check every verdict. Only trusted signing keys may be reused."""

    async def load_keys() -> Download[str, _SigningKeys]:
        return await cache.get(jwks_url, lambda: _fetch_nvidia_jwks(jwks_url))

    token, key_set = await gather_cancel_on_error(
        _fetch_nras_token(nvidia_payload, nras_url), load_keys()
    )
    kid = _nras_key_id(token)
    if key_set.expired or not any(key.key_id == kid for key in key_set.value[0].keys):
        cache.evict(key_set)
        key_set = await load_keys()
    keys, raw = key_set.value
    _verify_verdict(token, keys, nonce, kid)
    cache.remember(key_set)
    return GpuCollateral(
        request_payload=nvidia_payload, attestation_jwt=token, trusted_jwks=raw
    )


def local_gpu_verifier(
    collateral: GpuCollateral | None,
) -> NvidiaGpuVerifier:
    def verify_payload(payload: str) -> None:
        if (
            collateral is None
            or collateral.kind != 'nvidia'
            or collateral.request_payload != payload
        ):
            raise verification_failure(
                'input.invalid',
                {'field': 'collateral.gpu', 'reason': 'invalid_collateral'},
            )
        try:
            keys = _NvidiaJwksSchema.model_validate(collateral.trusted_jwks)
            key_set = jwt.PyJWKSet.from_dict(keys.model_dump())
        except (jwt.PyJWTError, ValueError, TypeError, KeyError) as error:
            raise _invalid_nras_response('invalid_jwks', error) from error
        _verify_verdict(
            collateral.attestation_jwt,
            key_set,
            decode_nvidia_payload_nonce(payload),
            _nras_key_id(collateral.attestation_jwt),
        )

    return verify_payload


def _verify_verdict(token: str, key_set: jwt.PyJWKSet, nonce: str, kid: str) -> None:
    claims = _verify_nras_jwt(token, key_set, kid)
    if bytes.fromhex(claims.eat_nonce) != bytes.fromhex(
        nonce.removeprefix('0x').removeprefix('0X')
    ):
        raise _jwt_failure('nonce_mismatch')
    if claims.overall_attestation_result:
        return
    raise verification_failure('gpu.attestation_rejected', {'source': 'nras'})


async def _fetch_nras_token(nvidia_payload: str, nras_url: str) -> str:
    try:
        response = await fetch_material(
            nras_url,
            method='POST',
            data=nvidia_payload,
            allow_redirects=False,
        )
    except (aiohttp.ClientError, TimeoutError, OSError) as error:
        raise verification_failure(
            'gpu.nras_request_failed',
            {'reason': 'transport'},
            retryable=True,
            cause=error,
        ) from error

    if not response.ok:
        raise verification_failure(
            'gpu.nras_request_failed',
            {'reason': 'http_status', 'status': response.status},
            retryable=should_retry_material(response.status, response.headers),
        )

    raw = _decode_nras_json(response)
    return _decode_nras_overall_attestation_jwt(raw)


def _decode_nras_json(response: FetchResponse) -> object:
    try:
        return json.loads(response.text())
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise _invalid_nras_response('invalid_json', error) from error


def _decode_nras_overall_attestation_jwt(value: object) -> str:
    try:
        return _NrasResponseSchema.model_validate(value).overall_attestation_jwt
    except ValidationError as error:
        raise _invalid_nras_response('invalid_schema', error) from error


async def _fetch_nvidia_jwks(jwks_url: str) -> _SigningKeys:
    try:
        response = await fetch_material(jwks_url, allow_redirects=False)
    except (aiohttp.ClientError, TimeoutError, OSError) as error:
        raise verification_failure(
            'gpu.jwks_request_failed',
            {'reason': 'transport'},
            retryable=True,
            cause=error,
        ) from error
    if not response.ok:
        raise verification_failure(
            'gpu.jwks_request_failed',
            {'reason': 'http_status', 'status': response.status},
            retryable=should_retry_material(response.status, response.headers),
        )
    try:
        key_set = _NvidiaJwksSchema.model_validate_json(response.text())
        raw = key_set.model_dump()
        return jwt.PyJWKSet.from_dict(raw), raw
    except (jwt.PyJWTError, ValueError, TypeError, KeyError) as error:
        raise _invalid_nras_response('invalid_jwks', error) from error


def _nras_key_id(token: str) -> str:
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as error:
        raise _jwt_failure('invalid_claims', error) from error
    if header.get('alg') != 'ES384':
        raise _jwt_failure('unsupported_algorithm')
    kid = header.get('kid')
    if not isinstance(kid, str) or not kid:
        raise _jwt_failure('key_not_found')
    return kid


def _verify_nras_jwt(
    token: str, key_set: jwt.PyJWKSet, kid: str
) -> _NrasOverallAttestationJwtClaimsSchema:
    try:
        try:
            key = key_set[kid]
        except KeyError as error:
            raise _jwt_failure('key_not_found', error) from error
        value = jwt.decode(
            token,
            key.key,
            algorithms=['ES384'],
            issuer=NVIDIA_ISSUER,
            options={'require': ['exp', 'nbf', 'iat'], 'verify_aud': False},
        )
        return _NrasOverallAttestationJwtClaimsSchema.model_validate(value)
    except jwt.ExpiredSignatureError as error:
        raise _jwt_failure('expired', error) from error
    except jwt.ImmatureSignatureError as error:
        raise _jwt_failure('not_yet_valid', error) from error
    except jwt.InvalidSignatureError as error:
        raise _jwt_failure('invalid_signature', error) from error
    except jwt.InvalidAlgorithmError as error:
        raise _jwt_failure('unsupported_algorithm', error) from error
    except jwt.InvalidTokenError as error:
        raise _jwt_failure('invalid_claims', error) from error
    except jwt.PyJWTError as error:
        raise _jwt_failure('invalid_signature', error) from error
    except (ValidationError, TypeError) as error:
        raise _jwt_failure('invalid_claims', error) from error


def _jwt_failure(reason: str, cause: BaseException | None = None):
    return verification_failure(
        'gpu.jwt_verification_failed', {'reason': reason}, cause=cause
    )


def _invalid_nras_response(reason: str, cause: BaseException | None = None):
    return verification_failure(
        'gpu.nras_response_invalid', {'reason': reason}, cause=cause
    )
