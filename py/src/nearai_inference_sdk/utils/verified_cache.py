"""Share downloads on one event loop and retain only verified inputs."""

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from time import monotonic
from weakref import WeakKeyDictionary

_TTL = 30
_CAPACITY = 64


@dataclass(frozen=True)
class Download[K, V]:
    key: K
    value: V
    expires_at: float


class VerifiedCache[K, V]:
    def __init__(self):
        self._entries: WeakKeyDictionary[
            asyncio.AbstractEventLoop, dict[K, Download[K, V]]
        ] = WeakKeyDictionary()
        self._pending: dict[
            tuple[asyncio.AbstractEventLoop, K], asyncio.Task[Download[K, V]]
        ] = {}

    async def get(self, key: K, load: Callable[[], Awaitable[V]]) -> Download[K, V]:
        loop = asyncio.get_running_loop()
        entries = self._entries.setdefault(loop, {})
        if hit := entries.get(key):
            if monotonic() < hit.expires_at:
                return hit
            del entries[key]

        async def download() -> Download[K, V]:
            value = await load()
            return Download(key, value, monotonic() + _TTL)

        pending_key = (loop, key)
        task = self._pending.get(pending_key)
        if task is None or task.done():
            task = loop.create_task(download())
            self._pending[pending_key] = task

            def cleanup(done: asyncio.Task[Download[K, V]]) -> None:
                if self._pending.get(pending_key) is done:
                    del self._pending[pending_key]
                if not done.cancelled():
                    done.exception()  # All waiters may have cancelled.

            task.add_done_callback(cleanup)
        return await asyncio.shield(task)

    def remember(self, entry: Download[K, V]) -> None:
        entries = self._entries[asyncio.get_running_loop()]
        if entry.expires_at <= monotonic() or entry.key in entries:
            return
        if len(entries) >= _CAPACITY:
            del entries[next(iter(entries))]
        entries[entry.key] = entry
