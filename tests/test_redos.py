"""ReDoS guard: every detector pattern must stay linear on adversarial input.

The probes live in ``_redos_harness`` and run in spawned child processes, so a
catastrophic pattern is killed on a timeout and reported with the detector
name and the input that hung, instead of hanging the suite. Growth is checked
by timing each input at size n and 2n, which does not depend on how fast or
loaded the machine is. See the harness docstring for the inputs.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable

import _redos_harness
import pytest
from _redos_harness import (
    FULL,
    NEAR_MISS,
    PATTERN,
    SCRUBBER,
    Config,
    Job,
    Result,
    _check_growth,
    literal_prefix,
    run_probes,
)

from piigex import Scrubber
from piigex.detectors import get_registry

_NAMES = sorted(get_registry())
_COMBINED = "engine"


def _engine_patterns() -> list[tuple[str, re.Pattern[str]]]:
    # The prefilter lanes are the regexes the engine searches through the text
    # with, so they get the pattern probe. The per-category bucket matchers only
    # run anchored at lane hits; the scrubber jobs cover them on the same inputs.
    s = Scrubber(detectors=_NAMES)
    out: list[tuple[str, re.Pattern[str]]] = []
    for i, lane in enumerate(s._lanes):
        out.append((f"lane{i}", lane.pattern))
        if lane.at_start is not None:
            out.append((f"lane{i}_start", lane.at_start))
    return out


def _registry_jobs() -> list[Job]:
    jobs = [
        Job(name, PATTERN, det.pattern.pattern, det.pattern.flags & ~re.UNICODE, FULL)
        for name, det in sorted(get_registry().items())
    ]
    jobs += [
        Job(f"{_COMBINED}_{label}", PATTERN, p.pattern, p.flags & ~re.UNICODE, NEAR_MISS)
        for label, p in _engine_patterns()
    ]
    jobs.append(Job("scrubber_default", SCRUBBER, "default"))
    jobs.append(Job("scrubber_all", SCRUBBER, "all"))
    return jobs


@pytest.fixture(scope="module")
def registry_results() -> dict[str, Result]:
    return run_probes(_registry_jobs(), workers=4, probe_timeout=10.0)


def _assert_ok(results: dict[str, Result], job_id: str) -> None:
    result = results[job_id]
    assert result.ok, f"{job_id}: " + "; ".join(result.problems)


def test_literal_prefix_helper() -> None:
    assert literal_prefix(r"(?<![A-Za-z0-9])CZ\d{8,10}(?![A-Za-z0-9])") == "CZ"
    assert literal_prefix(r"(?<![A-Za-z0-9+])\+{3}\d{3}") == ""
    assert literal_prefix(r"(?<![A-Za-z0-9])P\d{8}") == "P"
    assert literal_prefix(r"(?<!\d)\d{9}(?!\d)") == ""
    assert literal_prefix(r"(?<![A-Za-z0-9])NL\d{9}B\d{2}") == "NL"
    assert literal_prefix(r"(?<![\w])sk_live_[A-Za-z0-9]{24}") == "sk_live_"
    assert literal_prefix(r"api\.key=[a-z]+") == "api.key="
    assert literal_prefix(r"ab.c") == "ab"


@pytest.mark.parametrize("name", _NAMES)
def test_detector_pattern_is_linear(registry_results: dict[str, Result], name: str) -> None:
    _assert_ok(registry_results, name)


def test_engine_patterns_are_linear(registry_results: dict[str, Result]) -> None:
    ids = [j for j in registry_results if j.startswith(_COMBINED)]
    assert len(ids) >= 2, ids
    for job_id in ids:
        _assert_ok(registry_results, job_id)


@pytest.mark.parametrize("job_id", ["scrubber_default", "scrubber_all"])
def test_scrubber_scan_is_linear(registry_results: dict[str, Result], job_id: str) -> None:
    _assert_ok(registry_results, job_id)


def test_harness_flags_hanging_patterns() -> None:
    jobs = [
        Job("exponential_letters", PATTERN, r"((a+)+)+$"),
        Job("exponential_digits", PATTERN, r"((\d+)+)+x"),
        Job("polynomial", PATTERN, r"\d*\d*\d*x"),
    ]
    results = run_probes(jobs, workers=len(jobs), probe_timeout=2.0, cfg=Config(n=5_000))

    for job in jobs:
        assert not results[job.job_id].ok, f"{job.job_id} was not flagged"
        assert "timed out" in results[job.job_id].problems[0]
    assert results["exponential_letters"].problems[0].startswith("short_lower:")
    assert results["exponential_digits"].problems[0].startswith("short_digits:")


def test_harness_flags_quadratic_growth() -> None:
    # Run apart from the hanging patterns: those keep CPUs busy until they are
    # killed, and the contention would blur the n vs 2n timings measured here.
    jobs = [
        Job("quadratic", PATTERN, r"\d+x"),
        Job("linear_control", PATTERN, r"(?<!\d)\d{9}(?!\d)"),
    ]
    results = run_probes(jobs, workers=len(jobs), probe_timeout=5.0, cfg=Config(n=5_000))

    assert not results["quadratic"].ok, "quadratic was not flagged"
    assert any("superlinear growth" in p for p in results["quadratic"].problems)
    assert results["linear_control"].ok, results["linear_control"].problems


class _Clock:
    """Virtual CPU and wall clocks for the harness, advanced by the timed function.

    Real clocks make these synthetic cases flaky on Windows: thread CPU time is
    charged at 15.6 ms timer ticks, and a function that sleeps wakes on a tick and
    finishes before the next one, so its work is under-counted.
    """

    monotonic = staticmethod(time.monotonic)

    def __init__(self) -> None:
        self.cpu = 0.0
        self.wall = 0.0

    def thread_time(self) -> float:
        return self.cpu

    def perf_counter(self) -> float:
        return self.wall

    def run(self, cpu: float, idle: float = 0.0) -> None:
        self.cpu += cpu
        self.wall += cpu + idle


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> _Clock:
    fake = _Clock()
    monkeypatch.setattr(_redos_harness, "time", fake)
    return fake


def _cost(
    clock: _Clock, cfg: Config, lin: float, quad: float, idle_2n: float = 0.0
) -> Callable[[str], None]:
    # lin and quad are the linear and quadratic parts of t(n) at the default n.
    def fn(text: str) -> None:
        r = len(text) / cfg.n
        clock.run(lin * r + quad * r * r, idle_2n if len(text) == 2 * cfg.n else 0.0)

    return fn


def _growth(fn: Callable[[str], None], cfg: Config) -> tuple[bool, int, int, float, float]:
    return _check_growth(fn, lambda n: "a" * n, cfg.n, cfg.slack_s, cfg, lambda: None)


def test_load_on_the_first_check_does_not_skip_escalation(clock: _Clock) -> None:
    # A quadratic under the slack at n, with idle wall time only at 2n: the wall
    # check fails, the CPU confirmation passes, and 4n vs 16n must still flag it.
    cfg = Config()
    ok, small, large, ts, tl = _growth(_cost(clock, cfg, 0.0, 0.005, idle_2n=0.05), cfg)
    assert not ok and small == cfg.escalate * cfg.n, (small, large, ts, tl)


def test_quadratic_just_above_the_slack_is_flagged(clock: _Clock) -> None:
    # t(n) = 40 ms and t(2n) = 120 ms pass 3 t(n) + slack, with a suspect ratio.
    # Between 1 and 4 slacks the slack-free re-check compares n vs 4n: 400 ms
    # against 8 t(n) = 320 ms flags it without the costly 4n vs 16n escalation.
    cfg = Config()
    ok, small, large, ts, tl = _growth(_cost(clock, cfg, 0.02, 0.02), cfg)
    assert not ok and (small, large) == (cfg.n, 4 * cfg.n), (small, large, ts, tl)


def test_quadratic_far_above_the_slack_is_flagged(clock: _Clock) -> None:
    # t(n) = 100 ms, t(2n) = 310 ms: under 3 t(n) + slack, over 3 t(n). From
    # 4 slacks up the re-check stays at n vs 2n with no slack.
    cfg = Config()
    ok, small, large, ts, tl = _growth(_cost(clock, cfg, 0.045, 0.055), cfg)
    assert not ok and (small, large) == (cfg.n, 2 * cfg.n), (small, large, ts, tl)


def test_linear_cost_passes_the_recheck(clock: _Clock) -> None:
    # Idle wall time at 2n makes a linear cost look suspect (110 ms vs 40 ms)
    # without failing the first check; the n vs 4n CPU re-check must pass it.
    cfg = Config()
    ok, small, large, ts, tl = _growth(_cost(clock, cfg, 0.04, 0.0, idle_2n=0.03), cfg)
    assert ok and (small, large) == (cfg.n, 4 * cfg.n), (small, large, ts, tl)


def test_harness_flags_sparse_quadratic() -> None:
    # One trigger every 165 characters keeps t(n) near 5 ms at the default n,
    # below the slack, so only the 4n vs 16n escalation can catch the growth.
    jobs = [
        Job("sparse_quadratic", PATTERN, r"(?<![\w])[A-Z][\w+/]*y"),
        Job("linear_control", PATTERN, r"(?<![A-Za-z0-9])[A-Z]{2}\d{6}(?![A-Za-z0-9])"),
    ]
    cfg = Config()
    results = run_probes(jobs, workers=len(jobs), probe_timeout=10.0, cfg=cfg)

    sparse = [p for p in results["sparse_quadratic"].problems if p.startswith("sparse_trigger:")]
    # Which check catches it depends on machine speed, so only the flag is asserted.
    assert sparse, results["sparse_quadratic"].problems
    assert results["linear_control"].ok, results["linear_control"].problems
