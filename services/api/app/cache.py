"""A small in-memory cache: every response is kept for 60 s (data contract
section 9), so a Grafana dashboard refreshing often costs one DynamoDB read
a minute per panel, not one per viewer per refresh."""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Callable

TTL_SECONDS = 60
MAX_ENTRIES = 512  # cursors make keys unbounded; drop the oldest past this

_entries: OrderedDict[tuple, tuple[float, object]] = OrderedDict()
_lock = threading.Lock()


def get_or_compute(key: tuple, compute: Callable[[], object]) -> object:
    now = time.monotonic()
    with _lock:
        hit = _entries.get(key)
        if hit and now - hit[0] < TTL_SECONDS:
            return hit[1]
    value = compute()  # outside the lock: a slow read doesn't block others
    with _lock:
        _entries[key] = (now, value)
        _entries.move_to_end(key)
        while len(_entries) > MAX_ENTRIES:
            _entries.popitem(last=False)
    return value


def clear() -> None:
    with _lock:
        _entries.clear()
