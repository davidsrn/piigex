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
    _ratio_check,
    _Rule,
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
        Job("exponential_letters", PATTERN, r"(a+)+$"),
        Job("exponential_digits", PATTERN, r"(\d+)*x"),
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


def test_load_on_the_first_check_does_not_skip_escalation() -> None:
    # A quadratic cost that stays under the slack at n, plus a sleep that only
    # inflates the wall time at 2n: the wall-clock check fails, the CPU-time
    # confirmation passes, and the 4n vs 16n escalation must still flag it.
    def quadratic(text: str) -> None:
        sum(range(len(text) ** 2 // 1000))
        if len(text) == 2 * cfg.n:
            time.sleep(0.05)

    cfg = Config()
    ok, small, large, ts, tl = _check_growth(
        quadratic, lambda n: "a" * n, cfg.n, cfg.slack_s, cfg, lambda: None
    )
    assert not ok, (small, large, ts, tl)


def test_quadratic_just_above_the_slack_is_flagged() -> None:
    # t(n) sits just above the slack, where 4 t(n) is close to 3 t(n) + slack, so
    # the n vs 2n check can pass a quadratic. The slack-free re-check flags it
    # at n vs 2n (or, when load pushes the CPU-time t(n) below the slack, the 4n vs
    # 16n escalation does). The sparse quadratic base64 probe guards the cost. The
    # busy wait uses perf_counter, which is finer than the 15.6 ms thread clock.
    cfg = Config()
    per = 1.5 * cfg.slack_s / cfg.n**2

    def quadratic(text: str) -> None:
        t0 = time.perf_counter()
        while time.perf_counter() - t0 < per * len(text) ** 2:
            pass

    ok, small, large, ts, tl = _check_growth(
        quadratic, lambda n: "a" * n, cfg.n, cfg.slack_s, cfg, lambda: None
    )
    assert not ok, (small, large, ts, tl)


def test_linear_cost_above_the_slack_passes_the_recheck() -> None:
    # A linear cost with t(n) between 1 and 4 slacks reaches the slack-free
    # n vs 4n re-check only when a noisy first ratio looks suspect; the re-check
    # itself must pass it. Called directly so the band is exercised every run.
    cfg = Config()
    per = 2.0 * cfg.slack_s / cfg.n

    def linear(text: str) -> None:
        t0 = time.perf_counter()
        while time.perf_counter() - t0 < per * len(text):
            pass

    rule = _Rule(
        cfg.escalate_step,
        cfg.escalate_factor,
        cfg.escalate_suspect,
        cfg.retries,
        0.0,
        time.thread_time,
        use_mean=True,
        small_runs=5,
        min_span=0.1,
    )
    ok, tn, t4n = _ratio_check(linear, lambda n: "a" * n, cfg.n, rule, lambda: None)
    assert ok, (tn, t4n)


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
