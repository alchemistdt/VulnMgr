"""Small in-process sliding-window limiter (single server process).
Account lockout is stored in the database; this only slows down floods per IP."""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque


class SlidingWindow:
    def __init__(self, limit: int, window_sec: float):
        self.limit, self.window = limit, window_sec
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            if len(self._hits) > 50_000:  # bound memory under a spray of source IPs
                self._hits.clear()
            return True


class NonceCache:
    """Remembers agent request nonces for the signature validity window (replay protection)."""

    def __init__(self, ttl_sec: float = 660):
        self.ttl = ttl_sec
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()
        self._last_sweep = time.monotonic()

    def check_and_add(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            if now - self._last_sweep > 60:
                self._seen = {k: t for k, t in self._seen.items() if now - t < self.ttl}
                self._last_sweep = now
            if key in self._seen and now - self._seen[key] < self.ttl:
                return False
            self._seen[key] = now
            return True


login_ip_limiter = SlidingWindow(limit=30, window_sec=300)
enroll_ip_limiter = SlidingWindow(limit=60, window_sec=60)
download_ip_limiter = SlidingWindow(limit=30, window_sec=60)
agent_nonces = NonceCache()
