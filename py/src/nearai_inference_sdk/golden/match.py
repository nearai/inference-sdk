"""Match authenticated boot evidence and deployed images against a catalog."""

from __future__ import annotations

import asyncio
import json
import re
from datetime import UTC, datetime

from ..types.golden_measurements import (
    GoldenMeasurementsReport,
    GoldenMeasurementsResult,
)
from .compose import check_images, compose_images, managed_files
from .policy import Decision, golden_error
from .signed_catalog import _SCHEMA_VERSION, GoldenMeasurementsCatalog
from .source import _compose, _observe_download


class _CatalogMatch:
    """Compose downloads belong to the signed catalog that selected them."""

    def __init__(
        self, catalog: GoldenMeasurementsCatalog, *, online=False, archive=None
    ):
        self.catalog = catalog
        self._files = None if online else catalog._files
        self._archive = archive
        self._compose_tasks = {}

    async def _load_compose(self, digest, entry):
        async def load():
            try:
                return await _compose(digest, entry, self._files, self._archive)
            except BaseException:
                self._compose_tasks.pop(digest, None)
                raise

        if digest not in self._compose_tasks:
            task = asyncio.create_task(load())
            task.add_done_callback(_observe_download)
            self._compose_tasks[digest] = task
        images = await asyncio.shield(self._compose_tasks[digest])
        if images is None:
            raise golden_error('image')
        return images

    async def _check_report(
        self, report, kind, decision, checked
    ) -> GoldenMeasurementsReport:
        data = self.catalog._snapshot
        deployment = report.deployment
        check_boot(
            data,
            kind,
            report.boot_measurements,
            deployment,
            report.report.vm_config,
            decision,
        )
        snp = deployment.runtime_measurements.snp_launch_measurement
        result: GoldenMeasurementsReport = {
            'boot': 'verified',
            'mr_kms': 'verified' if snp is None else 'unavailable',
        }
        files = managed_files(deployment, data, decision)
        if not files:
            return result
        for digest, entry in files.items():
            if digest not in checked:
                images = await self._load_compose(digest, entry)
                check_images(images, data, decision)
                checked.add(digest)
        result['compose_manager'] = 'verified'
        result['compose_files'] = sorted(files)
        return result

    async def match(self, gateway, models) -> GoldenMeasurementsResult:
        catalog = self.catalog
        decision = Decision(datetime.now(UTC))
        checked = set()
        try:
            gateway_report = await self._check_report(
                gateway, 'cloud_api', decision, checked
            )
            model_reports = [
                await self._check_report(model, 'inference', decision, checked)
                for model in models
            ]
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise golden_error('invalid_evidence') from exc
        decision.finish(datetime.now(UTC))
        return {
            'schema_version': _SCHEMA_VERSION,
            'digest': catalog.digest,
            'published_at': catalog._snapshot['published_at'],
            'gateway': gateway_report,
            'models': model_reports,
        }


_FIELDS = {
    'vcpus': 'cpu_count',
    'memory_bytes': 'memory_size',
    'qemu': 'qemu_version',
    'gpus': 'num_gpus',
    'nvswitches': 'num_nvswitches',
}


def _check_keys(keys, kind, runtime):
    if not runtime.app_id or runtime.app_id != keys['app_ids'][kind]:
        raise golden_error('keys')
    if runtime.snp_launch_measurement is not None:
        return
    if not runtime.mr_kms or runtime.mr_kms not in keys['accepted_mr_kms']:
        raise golden_error('keys')


def _os_image_hash(kind, boot, runtime, vm):
    snp = runtime.snp_launch_measurement
    if snp is not None:
        if (
            kind != 'inference'
            or boot is not None
            or not re.fullmatch('[0-9a-f]{96}', snp)
        ):
            raise golden_error('shape')
        # SNP launch parameters override any values at the top level of the VM config.
        try:
            launch = json.loads(vm.get('sev_snp_measurement', '{}'))
        except (ValueError, TypeError):
            launch = {}
        for field in ('vcpu_type', 'guest_features'):
            vm[field] = launch.get(field) if isinstance(launch, dict) else None
        return vm.get('os_image_hash')
    return runtime.os_image_hash


def _tdx_registers(boot):
    if boot is None:
        raise golden_error('shape')
    registers = {
        'mrtd': boot.mr_td.hex(),
        'rtmr0': boot.rt_mr0.hex(),
        'rtmr1': boot.rt_mr1.hex(),
        'rtmr2': boot.rt_mr2.hex(),
    }
    if any(len(value) != 96 for value in registers.values()):
        raise golden_error('shape')
    return registers


def _matches_shape(shape, vm, expected, now):
    config = shape.get('vm_config')
    if not config or not {'vcpus', 'memory_bytes', 'qemu', 'gpus'} <= config.keys():
        return False
    if 'valid_from' in shape and datetime.fromisoformat(shape['valid_from']) > now:
        return False
    measurements = {
        key: shape[key]
        for key in ('measurement', 'mrtd', 'rtmr0', 'rtmr1', 'rtmr2')
        if key in shape
    }
    if measurements != expected:
        return False
    for key, value in config.items():
        actual = vm.get(_FIELDS.get(key, key))
        # JSON numbers share one type. Python booleans also compare equal to 0/1.
        if isinstance(actual, bool) != isinstance(value, bool) or actual != value:
            return False
    return True


def check_boot(data, kind, boot, deployment, vm_config, decision):
    runtime = deployment.runtime_measurements
    _check_keys(data['keys'], kind, runtime)
    try:
        vm = json.loads(vm_config)
    except (ValueError, TypeError) as exc:
        raise golden_error('shape') from exc
    if not isinstance(vm, dict):
        raise golden_error('shape')

    digest = _os_image_hash(kind, boot, runtime, vm)
    image = (
        data['os_images'].get(digest) if isinstance(digest, str) and digest else None
    )
    decision.check(image, 'os_image')
    if image['kind'] != kind:
        raise golden_error('os_image')
    snp = runtime.snp_launch_measurement
    expected = {'measurement': snp} if snp is not None else _tdx_registers(boot)
    if not any(
        _matches_shape(shape, vm, expected, decision.now) for shape in image['shapes']
    ):
        raise golden_error('shape')
    _check_boot_images(data, kind, deployment, decision)


def _check_boot_images(data, kind, deployment, decision):
    try:
        text = json.loads(deployment.app_compose)['docker_compose_file']
    except (ValueError, TypeError, KeyError) as exc:
        raise golden_error('image') from exc
    if not isinstance(text, str):
        raise golden_error('image')
    images, requires_manager = compose_images(text)
    check_images(images, data, decision)
    if kind == 'inference' and requires_manager and deployment.compose_manager is None:
        raise golden_error('missing_manager')
