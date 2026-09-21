"""Central rate limiter.

One limiter instance per session governs *every* outbound request, so adding
another agent or workflow can never multiply the traffic a program sees.

Two token buckets are consulted for each acquisition -- a global one and a
per-host one -- plus an optional minimum spacing and a rolling daily cap. The
clock and the sleep function are injectable so tests can prove the pacing
without waiting on a wall clock.
"""

from __future__ import annotations

import asyncio
import math
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .errors import RateLimitExceededError

Clock = Callable[[], float]
Sleeper = Callable[[float], Awaitable[None]]

_DAY_SECONDS = 86_400.0


class RateLimitConfig(BaseModel):
    """Traffic ceiling for one program."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    requests_per_second: float = Field(default=1.0, gt=0)
    burst: int = Field(default=1, ge=1)
    hard_max_requests_per_second: float | None = Field(default=None, gt=0)
    max_concurrent_requests: int = Field(default=1, ge=1)
    per_host_requests_per_second: float | None = Field(default=None, gt=0)
    per_host_burst: int | None = Field(default=None, ge=1)
    min_interval_seconds: float = Field(default=0.0, ge=0)
    max_requests_per_day: int | None = Field(default=None, ge=1)
    max_wait_seconds: float = Field(default=30.0, ge=0)

    @model_validator(mode="after")
    def _ceiling_is_above_the_operational_rate(self) -> "RateLimitConfig":
        ceiling = self.hard_max_requests_per_second
        if ceiling is None:
            return self
        if self.requests_per_second > ceiling:
            raise ValueError(
                f"requests_per_second ({self.requests_per_second}) exceeds "
                f"hard_max_requests_per_second ({ceiling})"
            )
        per_host = self.per_host_requests_per_second
        if per_host is not None and per_host > ceiling:
            raise ValueError(
                f"per_host_requests_per_second ({per_host}) exceeds "
                f"hard_max_requests_per_second ({ceiling})"
            )
        return self


@dataclass
class _TokenBucket:
    capacity: float
    rate: float
    tokens: float
    updated_at: float

    def _refill(self, now: float) -> None:
        elapsed = now - self.updated_at
        if elapsed > 0:
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
        self.updated_at = max(self.updated_at, now)

    def time_until(self, need: float, now: float) -> float:
        self._refill(now)
        if self.tokens >= need:
            return 0.0
        if self.rate <= 0:
            return math.inf
        return (need - self.tokens) / self.rate

    def consume(self, need: float, now: float) -> None:
        self._refill(now)
        self.tokens -= need


@dataclass
class RateLimiterStats:
    """Observable counters, handy for tests and the CLI."""

    acquired: int = 0
    total_wait_seconds: float = 0.0
    rejected: int = 0
    per_host: dict[str, int] = field(default_factory=dict)


class RateLimiter:
    """Async, fair-ordered token-bucket limiter.

    The internal lock is held across the sleep on purpose: acquisitions are
    serialized, so concurrent agents queue instead of racing past the budget.
    """

    def __init__(
        self,
        config: RateLimitConfig,
        *,
        clock: Clock = time.monotonic,
        sleep: Sleeper | None = None,
    ) -> None:
        self._config = config
        self._concurrency = asyncio.Semaphore(config.max_concurrent_requests)
        self._clock = clock
        self._sleep: Sleeper = sleep or asyncio.sleep
        self._lock = asyncio.Lock()
        now = clock()
        self._global = _TokenBucket(
            capacity=float(config.burst),
            rate=config.requests_per_second,
            tokens=float(config.burst),
            updated_at=now,
        )
        self._hard: _TokenBucket | None = None
        if config.hard_max_requests_per_second is not None:
            ceiling = config.hard_max_requests_per_second
            capacity = float(max(1, math.ceil(ceiling)))
            self._hard = _TokenBucket(
                capacity=capacity, rate=ceiling, tokens=capacity, updated_at=now
            )
        self._hosts: dict[str, _TokenBucket] = {}
        self._last_release: float | None = None
        self._day_started_at = now
        self._day_count = 0
        self.stats = RateLimiterStats()

    @property
    def config(self) -> RateLimitConfig:
        return self._config

    @property
    def concurrency(self) -> asyncio.Semaphore:
        """Caps requests in flight at once -- the other half of "not aggressive"."""
        return self._concurrency

    def _host_bucket(self, host: str, now: float) -> _TokenBucket | None:
        rate = self._config.per_host_requests_per_second
        if rate is None:
            return None
        bucket = self._hosts.get(host)
        if bucket is None:
            capacity = float(self._config.per_host_burst or self._config.burst)
            bucket = _TokenBucket(
                capacity=capacity, rate=rate, tokens=capacity, updated_at=now
            )
            self._hosts[host] = bucket
        return bucket

    def _roll_day(self, now: float) -> None:
        if now - self._day_started_at >= _DAY_SECONDS:
            self._day_started_at = now
            self._day_count = 0

    async def acquire(self, host: str, *, target: str | None = None) -> float:
        """Wait until one request to ``host`` is permitted.

        Returns:
            The number of seconds spent waiting.

        Raises:
            RateLimitExceededError: if the wait would exceed
                ``max_wait_seconds``, or the daily cap is spent.
        """
        async with self._lock:
            now = self._clock()
            self._roll_day(now)

            cap = self._config.max_requests_per_day
            if cap is not None and self._day_count >= cap:
                self.stats.rejected += 1
                raise RateLimitExceededError(
                    f"daily cap of {cap} requests reached",
                    target=target or host,
                    reason="daily_cap_reached",
                    details={"host": host, "max_requests_per_day": cap},
                )

            waits = [self._global.time_until(1.0, now)]
            if self._hard is not None:
                waits.append(self._hard.time_until(1.0, now))
            host_bucket = self._host_bucket(host, now)
            if host_bucket is not None:
                waits.append(host_bucket.time_until(1.0, now))
            if self._config.min_interval_seconds > 0 and self._last_release is not None:
                elapsed = now - self._last_release
                waits.append(max(0.0, self._config.min_interval_seconds - elapsed))

            wait = max(waits)
            if wait > self._config.max_wait_seconds:
                self.stats.rejected += 1
                raise RateLimitExceededError(
                    f"rate limit would require waiting {wait:.2f}s "
                    f"(max_wait_seconds={self._config.max_wait_seconds})",
                    target=target or host,
                    reason="wait_exceeds_ceiling",
                    details={"host": host, "required_wait_seconds": wait},
                )

            if wait > 0:
                await self._sleep(wait)

            release_at = self._clock()
            self._global.consume(1.0, release_at)
            if self._hard is not None:
                self._hard.consume(1.0, release_at)
            if host_bucket is not None:
                host_bucket.consume(1.0, release_at)
            self._last_release = release_at
            self._day_count += 1

            self.stats.acquired += 1
            self.stats.total_wait_seconds += wait
            self.stats.per_host[host] = self.stats.per_host.get(host, 0) + 1
            return wait
