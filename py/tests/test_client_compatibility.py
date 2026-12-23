"""Deprecated client methods are confined to this compatibility check."""

from .support.gateway import MODEL, Gateway


async def test_verify_alias_shares_deployment_cache(monkeypatch):
    gateway = Gateway()
    gateway.install(monkeypatch)
    async with gateway.client() as client:
        current = await client.verify_deployment(MODEL)
        assert await client.verify(MODEL) == current
        assert gateway.gateway_requests == 1
        await client.verify(MODEL, force_refresh=True)
        assert gateway.gateway_requests == 2
