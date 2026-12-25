"""Shared Chat inputs, model policies and async scheduling helpers."""

from __future__ import annotations

import asyncio
from contextlib import contextmanager

import httpx

from nearai_inference_sdk import (
    CpuVerifiers,
    ModelAttestationVerifiers,
    ModelVerificationOptions,
    ModelVerificationPolicy,
)

from .gateway import BASE_URL, MESSAGES, MODEL


def chat_request(*, stream: bool = False) -> httpx.Request:
    body = {'model': MODEL, 'messages': MESSAGES}
    if stream:
        body['stream'] = True
    return httpx.Request('POST', BASE_URL + 'chat/completions', json=body)


@contextmanager
def eager_tasks():
    loop = asyncio.get_running_loop()
    previous = loop.get_task_factory()
    try:
        loop.set_task_factory(asyncio.eager_task_factory)
        yield
    finally:
        loop.set_task_factory(previous)


def model_checks(gateway, deployment):
    return ModelVerificationOptions(
        verifiers=ModelAttestationVerifiers(
            cpu=CpuVerifiers(intel=gateway.quotes.__getitem__)
        ),
        policy=ModelVerificationPolicy(deployment=deployment),
    )
