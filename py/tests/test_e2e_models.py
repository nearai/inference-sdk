import json

from e2e.helpers import (
    chat_model_verification,
    decision_request,
    endpoint_models,
    selected_models,
)

from .support.gateway import MODEL, Gateway


async def test_gateway_only_chat_preflight(monkeypatch):
    gateway = Gateway()
    gateway.metadata.update(providerType='chutes', attestationSupported=False)
    gateway.install(monkeypatch)
    async with gateway.client(
        e2ee=False, model_verification=chat_model_verification('chutes')
    ) as client:
        result = await client.verify_deployment(MODEL)
        assert not result.models
        assert not gateway.model_requests


def test_suites_use_their_entries_from_the_shared_catalog(monkeypatch):
    monkeypatch.setenv(
        'NEARAI_E2E_MODELS',
        json.dumps(
            [
                {'id': 'near/chat', 'provider': 'near', 'endpoint': 'chat'},
                {'id': 'near/embed', 'provider': 'near', 'endpoint': 'embeddings'},
                {'id': 'typesafe/jev', 'provider': 'external', 'endpoint': 'systemone'},
                {'id': 'external/chat', 'provider': 'external', 'endpoint': 'chat'},
                {
                    'id': 'anthropic/text',
                    'provider': 'external',
                    'endpoint': 'messages',
                },
            ]
        ),
    )

    assert selected_models('chat', 'near') == ['near/chat']
    assert endpoint_models('embeddings') == [('near/embed', 'near')]
    assert selected_models('chat', 'external') == ['external/chat']
    assert (
        decision_request(selected_models('systemone', 'external')[0])['model']
        == 'typesafe/jev'
    )
    assert selected_models('messages', 'external') == ['anthropic/text']
