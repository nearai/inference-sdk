"""Deployment sessions own authenticated connections and the per-model evidence cache."""

from __future__ import annotations

import asyncio
from copy import deepcopy
from dataclasses import replace
from functools import partial
from time import monotonic

from ..attestation.verifiers import create_client_verifiers
from ..cloud_api.connection import CloudApiConnection
from ..cloud_api.metadata import validate_model_path_segment
from ..golden.verifier import (
    GoldenMeasurementsVerifier,
    can_refresh,
    run_golden_verifier,
)
from ..inference.options import (
    VerifyDeploymentOptions,
    request_options,
    resolve_golden_verifier,
)
from ..transport.pinned_tls import GatewayConnections
from ..types.inference_client import (
    AttestationVerificationResult,
    GatewayVerificationOptions,
    ModelVerificationOptions,
)
from ..utils.errors import ApiError, VerificationError, api_failure, error_from_failure
from . import gateway
from .gateway import Session


async def _check_golden(
    verifier: GoldenMeasurementsVerifier,
    current: Session,
    *,
    force_refresh=False,
    is_retry=False,
):
    evidence = deepcopy(current.evidence)
    try:
        return await run_golden_verifier(
            verifier,
            evidence.gateway,
            evidence.models,
            force_refresh=force_refresh,
            is_retry=is_retry,
        )
    except (ApiError, VerificationError) as error:
        own = error_from_failure(error.failure, cause=error.cause)
        own.partial_result = deepcopy(current.evidence)
        raise own from error.__cause__


class Sessions[Options: VerifyDeploymentOptions]:
    def __init__(self, options: Options, ttl: float):
        self.options = request_options(options)
        self.golden = resolve_golden_verifier(options.golden_measurements)
        self.cloud = CloudApiConnection(
            options.api_key,
            base_url=self.options.base_url,
            headers=self.options.headers,
            max_retries=options.max_retries,
        )
        gateway = options.gateway_verification or GatewayVerificationOptions()
        model = options.model_verification or ModelVerificationOptions()
        gateway_verifiers, model_verifiers = create_client_verifiers(
            gateway.verifiers, model.verifiers
        )
        self.gateway_checks = replace(gateway, verifiers=gateway_verifiers)
        self.model_checks = replace(model, verifiers=model_verifiers)
        self.ttl = ttl
        self.cached: dict[str, tuple[float, Session]] = {}
        self.pending: dict[str, asyncio.Task[Session]] = {}
        self.connections = GatewayConnections(self._invalidate_pin)

    async def aclose(self):
        self.cloud.close()
        pending = list(self.pending.values())
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        await self.connections.aclose()
        self.cached.clear()

    async def _refresh(self, model: str) -> Session:
        fresh = await gateway.establish_session(
            model,
            self.options,
            self.cloud,
            self.gateway_checks,
            self.model_checks,
            self.connections.connect,
        )
        if self.ttl and not fresh.missing_key:
            self.cached[model] = (monotonic() + self.ttl, fresh)
        return fresh

    def _settled(self, model: str, task: asyncio.Task[Session]) -> None:
        if self.pending.get(model) is task:
            del self.pending[model]
        # The last waiter may have been cancelled.
        if not task.cancelled():
            task.exception()

    async def _load(
        self, model: str, *, force_refresh: bool = False
    ) -> tuple[Session, bool]:
        self.cloud.ensure_open()
        if not model:
            raise api_failure(
                'api.invalid_input',
                {
                    'field': 'model',
                    'reason': 'missing_model',
                    'expected': 'a non-empty model ID',
                },
            )
        validate_model_path_segment(model)
        now = monotonic()
        self.cached = {
            key: entry for key, entry in self.cached.items() if entry[0] > now
        }
        if not force_refresh and model in self.cached:
            session = self.cached[model][1]
            if (
                session.selected
                and session.selected.model_key_id
                and not self.gateway_checks.include_spki_fingerprint
            ):
                # An unpinned connection cannot reuse the previous Gateway identity.
                identity, _ = await gateway.authenticate_gateway(
                    self.cloud, self.options, self.gateway_checks
                )
                session = replace(
                    session, evidence=replace(session.evidence, gateway=identity)
                )
            return session, True

        task = self.pending.get(model)
        if task is None or task.done():
            task = asyncio.create_task(self._refresh(model))
            if not task.done():
                self.pending[model] = task
                task.add_done_callback(partial(self._settled, model))
        # Cancellation of one waiter must not cancel the shared attestation.
        return await asyncio.shield(task), False

    def _invalidate_pin(self, pin: str) -> None:
        self.cached = {
            name: entry
            for name, entry in self.cached.items()
            if entry[1].evidence.gateway.tls_binding.spki_fingerprint != pin
        }

    def reject_key(self, model: str, current: Session) -> None:
        entry = self.cached.get(model)
        if entry is None or entry[1].selected is not current.selected:
            return
        next_session = current.next_candidate()
        if next_session is None:
            del self.cached[model]
        else:
            self.cached[model] = (entry[0], next_session)

    async def _authorize(
        self, model: str, force_refresh: bool = False, *, pin_model_key: bool = True
    ):
        current, cached = await self._load(model, force_refresh=force_refresh)
        if pin_model_key:
            current.require_model_key()
        if self.golden is None:
            return current, None
        try:
            return current, await _check_golden(
                self.golden, current, force_refresh=force_refresh
            )
        except VerificationError as error:
            if not cached or not can_refresh(error, 'attestations'):
                raise
        fresh, _ = await self._load(model, force_refresh=True)
        if pin_model_key:
            fresh.require_model_key()
        return fresh, await _check_golden(self.golden, fresh, is_retry=True)

    async def for_request(self, model: str, *, pin_model_key: bool = True) -> Session:
        current, _ = await self._authorize(model, pin_model_key=pin_model_key)
        return current

    async def verify_deployment(
        self, model: str, *, force_refresh: bool = False
    ) -> AttestationVerificationResult:
        current, summary = await self._authorize(model, force_refresh)
        evidence = deepcopy(current.evidence)
        return AttestationVerificationResult(
            gateway=evidence.gateway,
            models=evidence.models,
            verified_at=evidence.verified_at,
            golden_measurements=summary,
            model_key=current.model_key,
            ohttp_key_config=current.ohttp_key_config,
        )


async def verify_deployment(
    model: str,
    *,
    options: VerifyDeploymentOptions | None = None,
    force_refresh: bool = False,
) -> AttestationVerificationResult:
    """Check a deployment without sending a prompt or retaining its session."""
    sessions = Sessions(options or VerifyDeploymentOptions(), 0)
    try:
        return await sessions.verify_deployment(model, force_refresh=force_refresh)
    finally:
        await sessions.aclose()
