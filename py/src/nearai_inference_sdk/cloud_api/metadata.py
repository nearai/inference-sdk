"""Read the model capabilities used during deployment verification."""

from __future__ import annotations

from urllib.parse import quote

from ..boundaries.cloud_api import decode_model_attestation_capabilities
from ..types.cloud_api import ModelAttestationCapabilities
from .connection import CloudApiConnection, _invalid_input


def validate_model_path_segment(model: str) -> None:
    """Reject IDs that HTTP path normalization would resolve to another URL."""
    if model in {'.', '..'}:
        raise _invalid_input(
            'model',
            'unsupported_value',
            expected='a model ID other than "." or ".."',
            actual=model,
        )


async def get_model_attestation_capabilities(
    cloud: CloudApiConnection, model: str
) -> ModelAttestationCapabilities:
    """Read only the fields used to select a verification policy."""
    if not model:
        raise _invalid_input('model', 'missing_model')
    validate_model_path_segment(model)
    response = await cloud._get_json(
        f'model/{quote(model, safe="")}',
        'model_metadata',
    )
    return decode_model_attestation_capabilities(response.json)


def supports_near_model_attestation(metadata: ModelAttestationCapabilities) -> bool:
    """Return whether NEAR model attestation reports are expected for a model."""
    return metadata.provider_type == 'vllm' and metadata.attestation_supported
