"""Rate limiter: prove the budget is actually enforced."""

from __future__ import annotations

import asyncio
import time

import pytest

from bugbounty_agent.core.errors import RateLimitExceededError
from bugbounty_agent.core.ratelimit import RateLimitConfig, RateLimiter

from .conftest import FakeClock


def build(clock: FakeClock, **kwargs: object) -> RateLimiter:
    return RateLimiter(
        RateLimitConfig(**kwargs),  # type: ignore[arg-type]
        clock=clock,
        sleep=clock.sleep,
    )


async def test_requests_are_spaced_by_the_configured_rate() -> None:
    """2 req/s, burst 1 -> one immediately, then one every 500ms."""
    clock = FakeClock()
    limiter = build(clock, requests_per_second=2.0, burst=1)

    waits = [await limiter.acquire("example.com") for _ in range(4)]

    assert waits[0] == pytest.approx(0.0)
    assert waits[1] == pytest.approx(0.5)
    assert waits[2] == pytest.approx(0.5)
    assert waits[3] == pytest.approx(0.5)
    # 4 requests at 2/s starting from a burst of 1 => 1.5s of elapsed time.
    assert clock.now == pytest.approx(1_001.5)
    assert limiter.stats.acquired == 4


async def test_burst_is_honoured_then_the_rate_takes_over() -> None:
    clock = FakeClock()
    limiter = build(clock, requests_per_second=1.0, burst=3)

    waits = [await limiter.acquire("example.com") for _ in range(5)]

    assert waits[:3] == [0.0, 0.0, 0.0]          # burst spent instantly
    assert waits[3] == pytest.approx(1.0)        # then 1/s
    assert waits[4] == pytest.approx(1.0)


async def test_per_host_limit_is_independent_of_the_global_limit() -> None:
    clock = FakeClock()
    limiter = build(
        clock,
        requests_per_second=100.0,
        burst=100,
        per_host_requests_per_second=1.0,
        per_host_burst=1,
    )

    assert await limiter.acquire("a.example.com") == pytest.approx(0.0)
    assert await limiter.acquire("b.example.com") == pytest.approx(0.0)  # other host: free
    assert await limiter.acquire("a.example.com") == pytest.approx(1.0)  # same host: paced


async def test_min_interval_forces_spacing_even_with_tokens_available() -> None:
    clock = FakeClock()
    limiter = build(
        clock, requests_per_second=1000.0, burst=1000, min_interval_seconds=0.25
    )

    assert await limiter.acquire("example.com") == pytest.approx(0.0)
    assert await limiter.acquire("example.com") == pytest.approx(0.25)
    assert await limiter.acquire("example.com") == pytest.approx(0.25)


async def test_wait_beyond_the_ceiling_is_rejected_not_slept_off() -> None:
    clock = FakeClock()
    limiter = build(clock, requests_per_second=0.1, burst=1, max_wait_seconds=5.0)

    await limiter.acquire("example.com")
    with pytest.raises(RateLimitExceededError) as excinfo:
        await limiter.acquire("example.com")

    assert excinfo.value.reason == "wait_exceeds_ceiling"
    assert limiter.stats.rejected == 1
    assert clock.now == pytest.approx(1_000.0)   # no time was slept away


async def test_daily_cap_is_enforced() -> None:
    clock = FakeClock()
    limiter = build(clock, requests_per_second=1000.0, burst=1000, max_requests_per_day=3)

    for _ in range(3):
        await limiter.acquire("example.com")
    with pytest.raises(RateLimitExceededError) as excinfo:
        await limiter.acquire("example.com")
    assert excinfo.value.reason == "daily_cap_reached"

    clock.advance(86_401)
    assert await limiter.acquire("example.com") == pytest.approx(0.0)  # window rolled


async def test_concurrent_callers_share_one_budget() -> None:
    """Ten agents racing must not get ten times the traffic."""
    clock = FakeClock()
    limiter = build(clock, requests_per_second=10.0, burst=1)

    waits = await asyncio.gather(
        *(limiter.acquire("example.com") for _ in range(10))
    )

    assert sum(1 for wait in waits if wait == 0.0) == 1      # only the burst token
    assert sum(waits) == pytest.approx(0.9)                  # 9 gaps of 100ms
    assert clock.now == pytest.approx(1_000.9)
    assert limiter.stats.acquired == 10


async def test_real_clock_actually_sleeps() -> None:
    """Same guarantee against the real event loop, not just a fake clock."""
    limiter = RateLimiter(RateLimitConfig(requests_per_second=25.0, burst=1))

    started = time.perf_counter()
    for _ in range(4):
        await limiter.acquire("example.com")
    elapsed = time.perf_counter() - started

    assert elapsed >= 0.10   # 3 gaps of 40ms
    assert limiter.stats.acquired == 4
