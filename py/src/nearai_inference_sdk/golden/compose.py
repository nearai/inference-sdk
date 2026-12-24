"""Check image references and identify active Compose files."""

import re

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from .policy import golden_error
from .snapshot import parse_timestamp

_IMAGE = re.compile(
    r'(?:\$\{[A-Za-z_][A-Za-z0-9_]*:?-)?([A-Za-z0-9][A-Za-z0-9._:/-]*)@(sha256:[0-9a-f]{64})\b',
    re.IGNORECASE | re.ASCII,
)
_MANAGER_IMAGES = {'nearaidev/compose-manager', 'nearaidev/compose-manager-launcher'}


def compose_images(text, *, managed=False):
    refs = _image_refs(
        _strip_compose_comments(text) if managed else text, managed=managed
    )
    requires_manager = False
    try:
        compose = YAML(typ='safe').load(text)
        for service in compose.get('services', {'main': compose}).values():
            if not isinstance(service, dict):
                raise golden_error('image')
            if 'image' not in service:
                continue
            image = service['image']
            if not isinstance(image, str):
                raise golden_error('image')
            if (
                managed
                and service.get('build') is not None
                and service.get('pull_policy') == 'build'
                and '@' not in image
            ):
                continue
            if image.startswith('$') != image.endswith('}') or not re.fullmatch(
                r'(?:\$\{[a-z_][a-z0-9_]*:?-)?[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}\}?',
                image,
                re.IGNORECASE | re.ASCII,
            ):
                raise golden_error('image')
            service_refs = _image_refs(image)
            refs.update(service_refs)
            if not managed and any(name in _MANAGER_IMAGES for name, _ in service_refs):
                requires_manager = True
    except (YAMLError, TypeError, AttributeError) as exc:
        raise golden_error('image') from exc
    return refs, requires_manager


def _image_refs(text, *, managed=False):
    refs = _IMAGE.findall(text)
    markers = (
        len(re.findall(r'@sha256:[0-9a-f]{64}', text, re.IGNORECASE))
        if managed
        else text.lower().count('@sha256:')
    )
    if (not refs and not managed) or len(refs) != markers:
        raise golden_error('image')
    images = set()
    for ref, digest in refs:
        name = re.sub(
            r'^(?:index\.|registry-1\.)?docker\.io/(?:library/)?', '', ref.lower()
        )
        name = re.sub(r':[^/]*$', '', name)
        images.add((name, digest.lower()))
    return images


def check_images(images, data, decision):
    for name, digest in images:
        decision.check(data['images'].get(name, {}).get(digest), 'image')


def _action_time(entry):
    timestamp = entry['timestamp']
    parsed = parse_timestamp(timestamp)
    fraction = re.search(r'\.(\d+)', timestamp)
    digits = fraction[1] if fraction else ''
    # datetime retains microseconds. Keep the remaining nanoseconds for ties.
    return parsed, digits.ljust(9, '0')[6:]


def active_files(actions, data):
    """Resolve the active paths and digests against the authenticated catalog."""
    current = {}
    # Keep first-seen paths for downloads, with the last action winning ties.
    for action in actions:
        when = _action_time(action)
        if action['action'] in ('compose_up', 'compose_down'):
            if not action.get('file'):
                raise golden_error('invalid_evidence')
            path = action['file']
            if path not in current or when >= current[path][0]:
                current[path] = when, action
    result = {}
    for path, (_, action) in current.items():
        if action['action'] != 'compose_up':
            continue
        digest = action.get('file_sha256')
        if not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest):
            raise golden_error('compose_file')
        entry = data['compose_files'].get(digest)
        if entry is None or entry['path'] != path:
            raise golden_error('compose_file')
        result[digest] = entry
    return result


def _strip_compose_comments(text: str) -> str:
    return re.sub(r'(?:^|[ \t\r\n])#[^\r\n]*', ' ', text)


def managed_files(deployment, data, decision):
    manager = deployment.compose_manager
    if manager is None:
        return {}
    runtime = deployment.runtime_measurements
    if runtime.snp_launch_measurement is not None:
        raise golden_error('unsupported_snp_manager')
    instance = runtime.instance_id
    other = manager.runtime_measurements.instance_id
    if not instance or not re.fullmatch('[0-9a-fA-F]{40}', instance):
        raise golden_error('instance_binding')
    if instance.lower() != (other or '').lower():
        raise golden_error('instance_binding')
    for action in manager.actions:
        if action['action'] == 'compose_manager_started':
            check_images(_image_refs(action.get('image', '')), data, decision)
    files = active_files(manager.actions, data)
    if not files:
        raise golden_error('compose_file')
    for entry in files.values():
        decision.check(entry, 'compose_file')
    return files
