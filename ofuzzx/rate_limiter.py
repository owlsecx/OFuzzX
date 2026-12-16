from __future__ import annotations

import threading
import time

# ═══════════════════════════════════════════════════════════════
# RATE LIMITER  (token bucket, thread-safe)
# ═══════════════════════════════════════════════════════════════


class RateLimiter:
    """Simple thread-safe requests-per-second limiter. rate<=0 disables."""

    def __init__(self, rate: float) -> None:
        self.rate = float(rate)
        self._lock = threading.Lock()
        self._next = time.monotonic()

    def wait(self) -> None:
        if self.rate <= 0:
            return
        interval = 1.0 / self.rate
        with self._lock:
            now = time.monotonic()
            if self._next <= now:
                self._next = now + interval
                return
            sleep_for = self._next - now
            self._next += interval
        if sleep_for > 0:
            time.sleep(sleep_for)
