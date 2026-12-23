"""Share downloads on one event loop and retain only verified inputs."""

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from threading import Lock
from time import monotonic

_TTL = 30
_CAPACITY = 64


@dataclass(frozen=True)
class Download[K, V]:
    key: K
    value: V
    expires_at: float

    @property
    def expired(self) -> bool:
        return self.expires_at <= monotonic()


class VerifiedCache[K, V]:
    def __init__(self):
        self._lock = Lock()
        self._entries: dict[K, Download[K, V]] = {}
        self._pending: dict[
            tuple[asyncio.AbstractEventLoop, K], asyncio.Task[Download[K, V]]
        ] = {}

    def peek(self, key: K) -> Download[K, V] | None:
        with self._lock:
            entries = self._entries
            if hit := entries.get(key):
                if not hit.expired:
                    return hit
                del entries[key]
        return None

    def evict(self, entry: Download[K, V]) -> None:
        with self._lock:
            entries = self._entries
            if entries.get(entry.key) is entry:
                del entries[entry.key]

    def entry(self, key: K, value: V) -> Download[K, V]:
        return Download(key, value, monotonic() + _TTL)

    async def get(self, key: K, load: Callable[[], Awaitable[V]]) -> Download[K, V]:
        async def download() -> Download[K, V]:
            return self.entry(key, await load())

        return await self.get_entry(key, download)

    async def get_entry(
        self, key: K, download: Callable[[], Awaitable[Download[K, V]]]
    ) -> Download[K, V]:
        if hit := self.peek(key):
            return hit
        loop = asyncio.get_running_loop()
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
        with self._lock:
            entries = self._entries
            now = monotonic()
            hit = entries.get(entry.key)
            if entry.expires_at <= now or (hit and hit.expires_at > now):
                return
            if hit is not None:
                del entries[entry.key]
            elif len(entries) >= _CAPACITY:
                del entries[min(entries.values(), key=lambda item: item.expires_at).key]
            entries[entry.key] = entry
