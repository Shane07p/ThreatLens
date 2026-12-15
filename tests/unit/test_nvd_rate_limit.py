import threading

import pytest

from threatlens.ingest.fetch import TokenBucket


class FakeClock:
    """Injectable clock that records sleep calls instead of blocking."""

    def __init__(self) -> None:
        self.now = 0.0
        self.slept: list[float] = []

    def time(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


class LockedFakeClock(FakeClock):
    """FakeClock whose sleeps advance time atomically, for tests that share it across threads."""

    def __init__(self) -> None:
        super().__init__()
        self._lock = threading.Lock()

    def sleep(self, seconds: float) -> None:
        with self._lock:
            super().sleep(seconds)


def test_first_request_goes_out_immediately():
    """The first request for a key never waits."""
    c = FakeClock()
    b = TokenBucket(rate=5, per_seconds=30.0, clock=c.time, sleep=c.sleep)
    b.acquire()
    assert c.slept == []


def test_requests_are_paced_one_interval_apart():
    """At rate=5 per 30s, every request after the first waits 30 / 5 = 6 seconds."""
    c = FakeClock()
    b = TokenBucket(rate=5, per_seconds=30.0, clock=c.time, sleep=c.sleep)
    for _ in range(6):
        b.acquire()
    assert c.slept == pytest.approx([6.0] * 5)


def test_an_idle_interval_restores_the_token():
    """After one full interval of idle time, the next request goes out without waiting."""
    c = FakeClock()
    b = TokenBucket(rate=5, per_seconds=30.0, clock=c.time, sleep=c.sleep)
    b.acquire()
    c.now += 6.0
    b.acquire()
    assert c.slept == []


def test_partial_refill_shortens_the_wait():
    """Idle time already spent counts toward the next interval: only the rest is slept."""
    c = FakeClock()
    b = TokenBucket(rate=10, per_seconds=10.0, clock=c.time, sleep=c.sleep)
    b.acquire()
    c.now += 0.25  # a quarter of the 1-second interval
    b.acquire()
    assert c.slept == pytest.approx([0.75])


def test_single_token_rate():
    """Edge case: rate=1 should allow exactly one, then block."""
    c = FakeClock()
    b = TokenBucket(rate=1, per_seconds=1.0, clock=c.time, sleep=c.sleep)
    b.acquire()
    assert c.slept == []
    b.acquire()
    assert len(c.slept) == 1


def test_rate_limit_with_api_key():
    """When an API key is configured, rate limit is 50 requests per 30 seconds."""
    c = FakeClock()
    b = TokenBucket(api_key="test-key-123", clock=c.time, sleep=c.sleep)
    assert b.get_rate() == 50
    b.acquire()
    b.acquire()
    assert c.slept == pytest.approx([0.6], rel=1e-3)


def test_rate_limit_without_api_key():
    """When no API key is configured, rate limit is 5 requests per 30 seconds."""
    c = FakeClock()
    b = TokenBucket(api_key=None, clock=c.time, sleep=c.sleep)
    assert b.get_rate() == 5
    b.acquire()
    b.acquire()
    assert c.slept == pytest.approx([6.0], rel=1e-3)


def test_key_isolation_between_api_keys():
    """Rate limiting is per API key; using key A does not make key B or None wait."""
    c = FakeClock()
    b = TokenBucket(clock=c.time, sleep=c.sleep)

    b.acquire(api_key="key-A")
    b.acquire(api_key="key-B")
    b.acquire(api_key=None)
    assert c.slept == []

    b.acquire(api_key="key-A")
    assert c.slept == pytest.approx([0.6])


def test_invalid_init_parameters():
    """ValueError is raised when rate or per_seconds is zero or negative."""
    with pytest.raises(ValueError, match="rate must be greater than 0"):
        TokenBucket(rate=0)
    with pytest.raises(ValueError, match="rate must be greater than 0"):
        TokenBucket(rate=-5)
    with pytest.raises(ValueError, match="per_seconds must be greater than 0"):
        TokenBucket(per_seconds=0)
    with pytest.raises(ValueError, match="per_seconds must be greater than 0"):
        TokenBucket(per_seconds=-10.0)


def test_whitespace_api_key_uses_unauthenticated_rate():
    """Empty or whitespace-only API keys fall back to unauthenticated limit (5)."""
    c = FakeClock()
    b = TokenBucket(api_key="   ", clock=c.time, sleep=c.sleep)
    assert b.get_rate() == 5
    assert b.get_rate("") == 5


def test_instance_default_key_vs_acquire_override():
    """acquire() uses instance default_api_key when None, or explicit override when passed."""
    c = FakeClock()
    b = TokenBucket(api_key="default-key", clock=c.time, sleep=c.sleep)
    assert b.get_rate() == 50
    assert b.get_rate("override-key") == 50
    assert b.get_rate(None) == 50

    b.acquire()
    assert pytest.approx(b.get_tokens("default-key")) == 0.0
    assert pytest.approx(b.get_tokens("override-key")) == 1.0


def test_fractional_token_refill_and_wait_time():
    """Exact boundary test: fractional tokens refill proportionally and sleep required deficit."""
    c = FakeClock()
    b = TokenBucket(rate=5, per_seconds=30.0, clock=c.time, sleep=c.sleep)

    b.acquire()
    assert pytest.approx(b.get_tokens()) == 0.0

    # Wait 3 seconds -> 3 / 30 * 5 = 0.5 tokens refilled
    c.now += 3.0
    assert pytest.approx(b.get_tokens()) == 0.5

    # Acquiring now requires 0.5 token deficit -> 0.5 * (30 / 5) = 3.0 seconds sleep
    b.acquire()
    assert len(c.slept) == 1
    assert pytest.approx(c.slept[0]) == 3.0
    assert pytest.approx(b.get_tokens()) == 0.0


def test_clock_moving_backwards_handled_gracefully():
    """Clock jump backwards (NTP drift) does not crash, corrupt token counts, or let the
    next request out before one interval has passed since the last one."""
    c = FakeClock()
    c.now = 100.0
    b = TokenBucket(rate=5, per_seconds=30.0, clock=c.time, sleep=c.sleep)
    b.acquire()

    # Move clock back to 50.0
    c.now = 50.0
    assert b.get_tokens() >= 0.0
    b.acquire()
    assert c.now >= 100.0 + 6.0 - 1e-9


def test_tokens_capped_at_capacity():
    """Token accumulation is capped at one even after long idle periods."""
    c = FakeClock()
    b = TokenBucket(rate=5, per_seconds=30.0, clock=c.time, sleep=c.sleep)
    b.acquire()
    c.now += 1000.0
    assert pytest.approx(b.get_tokens()) == 1.0


def test_concurrent_acquires():
    """Thread safety: concurrent acquires never grant more than the elapsed time pays for.

    100 grants at rate=100 per 30s need 99 intervals of 0.3s between the first and last.
    """
    c = LockedFakeClock()
    b = TokenBucket(rate=100, per_seconds=30.0, clock=c.time, sleep=c.sleep)

    threads = []
    for _ in range(10):
        t = threading.Thread(target=lambda: [b.acquire() for _ in range(10)])
        threads.append(t)
        t.start()

    for t in threads:
        t.join()

    assert c.now >= 99 * (30.0 / 100) - 1e-6
    assert 0.0 <= b.get_tokens() <= 1.0


def test_lock_released_during_sleep_across_keys():
    """Sleeping for one rate-limited key does not lock or block acquisitions for another key."""
    import time

    c = FakeClock()
    b = TokenBucket(rate=1, per_seconds=10.0, clock=c.time, sleep=c.sleep)

    # Exhaust keyA
    b.acquire(api_key="keyA")

    key_b_acquired = False

    def acquire_key_a():
        # Will block and sleep for keyA
        b.acquire(api_key="keyA")

    def acquire_key_b():
        nonlocal key_b_acquired
        time.sleep(0.01)
        b.acquire(api_key="keyB")
        key_b_acquired = True

    t_a = threading.Thread(target=acquire_key_a)
    t_b = threading.Thread(target=acquire_key_b)

    t_a.start()
    t_b.start()

    t_b.join(timeout=1.0)
    assert key_b_acquired is True
    t_a.join()


def test_acquire_terminates_with_non_integer_rate_and_window():
    """Floating-point round-trip in wait_time must not cause infinite sleep loop.

    wait_time = deficit * (per_seconds / rate) is computed so that the following
    refill should restore exactly 1.0 token. But (per_seconds/rate)*(rate/per_seconds)
    is not always exactly 1.0 in IEEE-754. Without a small epsilon in the >= 1.0 check,
    the bucket loops forever on infinitesimally small sleeps. Guard with a bounded
    iteration count to catch any regression.
    """
    c = FakeClock()
    b = TokenBucket(rate=3, per_seconds=10.0, clock=c.time, sleep=c.sleep)
    # Acquire 10 tokens — the first is free, every later one sleeps exactly once.
    for _ in range(10):
        b.acquire()
    # Must have completed without hanging; sleep count should be finite and bounded.
    assert len(c.slept) == 9
    assert all(s > 0 for s in c.slept)


def _max_requests_in_any_window(times: list[float], window: float) -> int:
    """Largest number of request times inside any half-open window [t, t + window).

    Every busiest window can be shifted to start at a request, so checking the windows
    that begin at each request time is enough. The 1 microsecond slack absorbs float
    rounding in the fake clock's accumulated sleeps; it is far below any real latency.
    """
    return max(sum(1 for u in times if t <= u < t + window - 1e-6) for t in times)


@pytest.mark.parametrize(("api_key", "rate"), [(None, 5), ("test-key", 50)])
def test_no_rolling_window_exceeds_the_nvd_rate(api_key, rate):
    """NVD enforces its limit over any rolling 30-second window, and answers an
    over-limit client with 403s.

    A bucket that started full let 9 requests through in the first 30 seconds at
    5/30s: a burst of 5 at t=0, then one every 6 seconds on top of it. The idle gap
    halfway checks that a pause between requests banks no burst either.
    """
    c = FakeClock()
    b = TokenBucket(api_key=api_key, clock=c.time, sleep=c.sleep)
    times = []
    for i in range(4 * rate):
        if i == 2 * rate:
            c.now += 100.0
        b.acquire()
        times.append(c.now)
    assert _max_requests_in_any_window(times, 30.0) <= rate
