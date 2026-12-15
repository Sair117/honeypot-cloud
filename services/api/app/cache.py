"""A small in-memory cache: every response is kept for 60 s (data contract
section 9), so a Grafana dashboard refreshing often costs one DynamoDB read
a minute per panel, not one per viewer per refresh.

Requests that arrive together for the same key share one read: the first one
computes and the others wait for its result. A dashboard fires all its panels
at once when it opens, and the Overview's six panels all ask for the same
/stats, so without this each of them started the same slow read.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Callable

TTL_SECONDS = 60
MAX_ENTRIES = 512  # cursors make keys unbounded; drop the oldest past this

# key -> (when it expires, value)
_entries: OrderedDict[tuple, tuple[float, object]] = OrderedDict()
# key -> set once the read in progress for it has finished
_reading: dict[tuple, threading.Event] = {}
_lock = threading.Lock()


def get_or_compute(
    key: tuple, compute: Callable[[], object], ttl: float = TTL_SECONDS
) -> object:
    while True:
        with _lock:
            now = time.monotonic()
            hit = _entries.get(key)
            if hit and now < hit[0]:
                return hit[1]
            reading = _reading.get(key)
            if reading is None:
                done = _reading[key] = threading.Event()
                break
        # Another request is reading this key: wait for it, then look again.
        # If its read failed, nothing was stored, and one waiter reads instead.
        reading.wait()

    try:
        value = compute()  # outside the lock: a slow read doesn't block others
        with _lock:
            _entries[key] = (now + ttl, value)
            _entries.move_to_end(key)
            while len(_entries) > MAX_ENTRIES:
                _entries.popitem(last=False)
    finally:
        with _lock:
            del _reading[key]
        done.set()
    return value


def clear() -> None:
    with _lock:
        _entries.clear()
