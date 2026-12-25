"""Run Gateway scenarios over both HTTP and OHTTP."""

from __future__ import annotations

import pytest

from .support.gateway import Gateway
from .support.gateway_ohttp import ObliviousGateway


@pytest.fixture(params=[Gateway, ObliviousGateway], ids=['direct', 'ohttp'])
def gateway(request, monkeypatch):
    instance = request.param()
    instance.install(monkeypatch)
    return instance
