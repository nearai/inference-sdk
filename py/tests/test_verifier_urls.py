import json

import pytest

from nearai_inference_sdk import (
    SnpReportEvidence,
    VerificationError,
    create_default_amd_cpu_verifier,
    create_default_intel_cpu_verifier,
    create_default_nvidia_gpu_verifier,
)

from .support.paths import SHARED_FIXTURES


@pytest.mark.parametrize('suffix', ['?route=one', '#section', '?', '#'])
@pytest.mark.parametrize(
    ('factory', 'field', 'evidence'),
    [
        (create_default_amd_cpu_verifier, 'kds_url', SnpReportEvidence(report=b'')),
        (create_default_intel_cpu_verifier, 'pccs_url', ''),
    ],
)
async def test_cpu_verifier_rejects_query_or_fragment_before_parsing_evidence(
    factory, field, evidence, suffix
):
    verifier = factory(**{field: 'https://proxy.example/prefix' + suffix})
    await assert_invalid_url(
        verifier, evidence, field, 'a URL without a query or fragment'
    )


@pytest.mark.parametrize('suffix', ['#section', '#', '?route=one#section'])
@pytest.mark.parametrize('field', ['nras_url', 'jwks_url'])
async def test_nvidia_verifier_rejects_fragment_before_parsing_evidence(field, suffix):
    verifier = create_default_nvidia_gpu_verifier(
        **{field: 'https://proxy.example/prefix' + suffix}
    )
    await assert_invalid_url(verifier, '', field, 'a URL without a fragment')


async def assert_invalid_url(verifier, evidence, field, expected):
    with pytest.raises(VerificationError) as raised:
        await verifier(evidence)
    assert raised.value.failure.code == 'input.invalid'
    assert raised.value.failure.details == {
        'field': field,
        'reason': 'invalid_url',
        'expected': expected,
    }
    assert not raised.value.retryable


@pytest.mark.parametrize(
    'url',
    [
        *json.loads((SHARED_FIXTURES / 'invalid-verifier-urls.json').read_text()),
        '/proxy',
    ],
)
async def test_invalid_vendor_url_precedes_evidence_parsing(url):
    for field, verify, evidence in [
        ('pccs_url', create_default_intel_cpu_verifier(pccs_url=url), ''),
        (
            'kds_url',
            create_default_amd_cpu_verifier(kds_url=url),
            SnpReportEvidence(report=b''),
        ),
        ('nras_url', create_default_nvidia_gpu_verifier(nras_url=url), ''),
        ('jwks_url', create_default_nvidia_gpu_verifier(jwks_url=url), ''),
    ]:
        with pytest.raises(VerificationError) as error:
            await verify(evidence)
        assert error.value.failure.code == 'input.invalid'
        assert error.value.failure.details == {'field': field, 'reason': 'invalid_url'}
        assert not error.value.retryable
