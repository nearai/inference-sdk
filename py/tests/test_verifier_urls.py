import pytest

from nearai_inference_sdk import (
    SnpReportEvidence,
    VerificationError,
    create_default_amd_cpu_verifier,
    create_default_intel_cpu_verifier,
    create_default_nvidia_gpu_verifier,
)


@pytest.mark.parametrize('suffix', ['?route=one', '#section', '?', '#'])
@pytest.mark.parametrize(
    ('factory', 'field', 'evidence'),
    [
        (create_default_amd_cpu_verifier, 'kds_url', SnpReportEvidence(report=b'')),
        (create_default_intel_cpu_verifier, 'pccs_url', ''),
        (create_default_nvidia_gpu_verifier, 'nras_url', ''),
        (create_default_nvidia_gpu_verifier, 'jwks_url', ''),
    ],
)
async def test_verifier_rejects_url_before_parsing_evidence(
    factory, field, evidence, suffix
):
    verifier = factory(**{field: 'https://proxy.example/prefix' + suffix})
    with pytest.raises(VerificationError) as raised:
        await verifier(evidence)
    assert raised.value.failure.code == 'input.invalid'
    assert raised.value.failure.details == {
        'field': field,
        'reason': 'invalid_url',
        'expected': 'a URL without a query or fragment',
    }
    assert not raised.value.retryable
