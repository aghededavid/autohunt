"""
Token-bucket rate limiter — shared across all scanning modules.
Each target host gets its own bucket so one host doesn't starve another.
"""

import math
import threading
import time
from dataclasses import dataclass, field


@dataclass
class Bucket:
    capacity: float
    rate: float
    tokens: float = field(init=False)
    last_refill: float = field(init=False)
    lock: threading.Lock = field(default_factory=threading.Lock, init=False)

    def __post_init__(self):
        self.tokens = self.capacity
        self.last_refill = time.monotonic()

    def acquire(self, amount: float = 1.0) -> None:
        with self.lock:
            self._refill()
            while self.tokens < amount:
                wait = (amount - self.tokens) / self.rate
                self.lock.release()
                time.sleep(wait)
                self.lock.acquire()
                self._refill()
            self.tokens -= amount

    def _refill(self) -> None:
        now = time.monotonic()
        elapsed = now - self.last_refill
        self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
        self.last_refill = now


class RateLimiter:
    def __init__(self, default_rps: float = 100, burst_multiplier: float = 1.5):
        if (
            isinstance(default_rps, bool)
            or not math.isfinite(default_rps)
            or default_rps <= 0
        ):
            raise ValueError("default_rps must be a positive finite number")
        self.default_rps = default_rps
        self.burst_multiplier = burst_multiplier
        self.burst = default_rps * burst_multiplier
        self._buckets: dict = {}
        self._lock = threading.Lock()

    def configure_default_limit(self, default_rps: float) -> None:
        if (
            isinstance(default_rps, bool)
            or not math.isfinite(default_rps)
            or default_rps <= 0
        ):
            raise ValueError("default_rps must be a positive finite number")
        with self._lock:
            if self.default_rps == default_rps:
                return
            self.default_rps = default_rps
            self.burst = default_rps * self.burst_multiplier
            self._buckets.clear()

    def acquire(self, host: str, tokens: float = 1.0) -> None:
        bucket = self._get_bucket(host)
        bucket.acquire(tokens)

    def set_host_limit(self, host: str, rps: float) -> None:
        with self._lock:
            self._buckets[host] = Bucket(capacity=rps * 1.5, rate=rps)

    def _get_bucket(self, host: str) -> Bucket:
        with self._lock:
            if host not in self._buckets:
                self._buckets[host] = Bucket(capacity=self.burst, rate=self.default_rps)
            return self._buckets[host]
