"""Collect live cases offline from the shared model list."""

import json
import os
from pathlib import Path

import pytest


def pytest_configure(config: pytest.Config) -> None:
    if not config.option.collectonly or 'NEARAI_E2E_MODELS' in os.environ:
        return

    manifest = Path(__file__).resolve().parents[2] / 'e2e' / 'models.json'
    models = json.loads(manifest.read_text(encoding='utf-8'))
    os.environ['NEARAI_E2E_MODELS'] = json.dumps(
        [
            {
                'id': model['id'],
                'provider': model['provider'],
                'endpoint': endpoint,
                'ephemeral': endpoint == 'chat' and model.get('ephemeral', False),
                'pq': endpoint == 'chat' and model.get('pq', False),
                'amd': model['provider'] == 'near' and model.get('amd', False),
            }
            for model in models
            for endpoint in model['endpoints']
        ]
    )
