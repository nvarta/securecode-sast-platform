"""Small in-memory rate limiter (per client IP) used by the HTTP middleware.

For multi-replica deployments swap this for a Redis token bucket - the
interface intentionally matches what such a backend would expose.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from typing import Deque, Dict, Tuple

from app.core.config import settings


class SlidingWindowLimiter:
    def __init__(self, limit: int, period: int):
        self.limit = max(1, limit)
        self.period = max(1, period)
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str) -> Tuple[bool, int]:
        """Return ``(allowed, remaining)``."""
        now = time.monotonic()
        with self._lock:
            bucket = self._hits[key]
            while bucket and now - bucket[0] > self.period:
                bucket.popleft()
            if len(bucket) >= self.limit:
                return False, 0
            bucket.append(now)
            return True, self.limit - len(bucket)

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._hits.clear()
            else:
                self._hits.pop(key, None)


limiter = SlidingWindowLimiter(settings.RATE_LIMIT_REQUESTS, settings.RATE_LIMIT_PERIOD)
