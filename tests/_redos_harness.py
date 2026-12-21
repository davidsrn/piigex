"""Probe harness for the ReDoS tests.

Probes run in spawned child processes so that a pattern with catastrophic
backtracking is killed on a timeout instead of hanging the test run. Each
child reports progress on a pipe (job id and input label before every probe),
which lets the parent name the detector and the input that hung.

Two checks run per job:

- Short near-miss inputs (24 characters that almost match, then ``!``) run
  first. Exponential patterns hang on these and hit the timeout.
- Scaled inputs run at size n and 2n. A linear pattern takes about twice as
  long at 2n; ``t2n >= 3 * tn + slack`` flags quadratic or worse growth. A
  ratio is less sensitive to machine speed than an absolute budget, but it is
  not immune: timings below a few milliseconds are mostly noise. The absolute
  ``slack`` keeps such tiny timings from failing on noise alone. It can also
  hide a sparse quadratic whose t(n) is only a few milliseconds, so when
  t(n) is below the slack and the ratio still looks superlinear, the check is
  repeated once at 4n vs 16n with ``t16n >= 8 * t4n + slack``. The 4x size
  step puts the threshold a factor of 2 away from both the linear ratio (4)
  and the quadratic one (16). The slack still hides a pure quadratic below
  about 0.5 ms at n (about 5 s per MB), and a quadratic part smaller than a
  quarter of a larger linear cost never reaches the second check, because the
  first ratio stays below its escalation gate.
  The second check measures thread CPU time, so preemption on a busy machine
  does not count; wall time there produced false flags under load.
"""

from __future__ import annotations

import multiprocessing as mp
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from multiprocessing import connection as mp_connection
from typing import Any

from piigex import Scrubber
from piigex.detectors import get_registry

PATTERN = "pattern"
SCRUBBER = "scrubber"
FULL = "full"
NEAR_MISS = "near_miss"


@dataclass(frozen=True)
class Job:
    job_id: str
    kind: str  # PATTERN or SCRUBBER
    payload: str  # pattern source, or "default" / "all" for SCRUBBER
    flags: int = re.ASCII
    inputs: str = FULL  # FULL or NEAR_MISS (PATTERN jobs only)


@dataclass
class Result:
    job_id: str
    ok: bool = True
    problems: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Config:
    n: int = 10_000
    scrubber_n: int = 50_000
    slack_s: float = 0.02
    scrubber_slack_s: float = 0.05
    factor: float = 3.0
    retries: int = 4
    # Ratios between this and factor are re-measured too: on a noisy machine a
    # quadratic pattern can show 2.8x once and 4x on every other try.
    suspect: float = 2.5
    # Second check when the slack hid a superlinear ratio: escalate*n vs
    # escalate*escalate_step*n (4n vs 16n), flagged at escalate_factor.
    escalate: int = 4
    escalate_step: int = 4
    escalate_factor: float = 8.0
    escalate_suspect: float = 6.0
    escalate_retries: int = 2
    # The second check times with thread CPU time, not wall time. Under heavy
    # load a run of tens of milliseconds gets preempted for whole scheduler
    # quanta, which inflates long runs more than short ones and fakes growth.
    # On Windows the thread clock ticks in steps of about 15.6 ms, so this
    # slack covers a few ticks.
    escalate_slack_s: float = 0.05


# ---------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------

NEAR_MISS_UNITS: list[tuple[str, str]] = [
    ("lower", "a" * 24 + "!"),
    ("upper", "A" * 24 + "!"),
    ("digits", "1" * 24 + "!"),
    ("upper_digit", "A1" * 12 + "!"),
    ("lower_dot", "a." * 12 + "!"),
    ("lower_underscore", "a_" * 12 + "!"),
    ("lower_equals", "a=" * 12 + "!"),
]

# (label, head, repeated unit, tail); the text at size n is head + unit*n + tail.
SCALED_UNITS: list[tuple[str, str, str, str]] = [
    ("digits", "", "1", ""),
    ("digits_dash", "", "1-", ""),
    ("digits_space", "", "1 ", ""),
    ("digits_dot", "", "1.", ""),
    ("digits_slash", "", "1/", ""),
    ("digits_plus", "", "1+", ""),
    ("digit_blocks", "", "1" * 31 + " ", ""),
    ("upper", "", "A", ""),
    ("lower", "", "a", ""),
    ("upper_digit", "", "A1", ""),
    ("upper_digit_space", "", "AB12 ", ""),
    ("underscore_words", "", "abc_def_", ""),
    ("email", "", "a@a.", ""),
    ("email_dots", "a@", "a.", "1"),
    ("email_dashes", "a@", "a-", ""),
    ("colons", "", ":", ""),
    ("hex_colon", "", "ff:", ""),
    ("hex_colon_short", "", "1:", ""),
    ("ipv6_double_colon", "", "ffff::", ""),
    ("ipv6_near_miss", "", "1:2:3:4:5:6:7:", ""),
    ("hex_dash", "", "ff-", ""),
    ("hex_dot", "", "ffff.", ""),
    ("hex_run", "", "0123456789abcdef", ""),
    ("base64", "", "QWxhZGRpbjpvcGVuIHNlc2FtZQ+/", "=="),
    ("base64url", "", "QWxhZGRpbjpvcGVuIHNlc2FtZQ-_", ""),
    ("jwt_like", "eyJ", "a.", ""),
    ("ipv4ish", "", "1.1.1.", ""),
    ("phone_es", "", "+34 6", ""),
    ("phone_us", "", "+1 (2", ""),
    ("phone_parens", "+1", "(", "x"),
    ("phone_seps", "+1", " .-()", ""),
    # One trigger (a non-word character, then an uppercase letter) every 165
    # characters, inside a run that a greedy [\w+/]* class can eat to the end.
    ("sparse_trigger", "", "+A" + "b" * 163, ""),
    # Tolerant matching (docs/api.md, Folded characters and separators): text the engine folds
    # (NBSP groups, zero-width spaces between digits), IBAN-like groups split by
    # line breaks, runs of Latin letters before an @, and groups whose candidates
    # fail the checksum, so the engine tries every shorter end.
    ("nbsp_digit_groups", "", "1234\u00a0", ""),
    ("zwsp_digits", "", "1\u200b", ""),
    ("upper_digit_newline", "", "AB12\n", ""),
    ("latin_before_at", "", "\u00e9", "@example.com"),
    ("latin_marks_before_at", "", "e\u0301", "%40example.com"),
    ("retreat_upper_digit_space", "IBAN ", "AB12 ", "AND"),
    ("retreat_lower_digit_space", "", "ab12 ", ""),
    ("retreat_upper_digit_dash", "", "AB12-", ""),
]

_LOOKBEHIND = re.compile(r"^\(\?<!(?:\\.|\[(?:\\.|[^\]])*\]|[^)])*\)")
# Escaped punctuation, or a plain character that is literal in a regex. An
# unescaped "." is a wildcard, so it ends the prefix.
_LITERAL_TOKEN = re.compile(r"\\([+.\-/=_@:])|([A-Za-z0-9 @:/=_-])")


def repeat(unit: str, size: int) -> str:
    return (unit * (size // len(unit) + 1))[:size]


def literal_prefix(pattern: str) -> str:
    """Return the literal text a pattern starts with, after any lookbehind.

    Classes, groups and quantifiers end the prefix; a trailing character that
    a quantifier applies to is dropped.
    """
    body = _LOOKBEHIND.sub("", pattern, count=1)
    chars: list[str] = []
    pos = 0
    while True:
        m = _LITERAL_TOKEN.match(body, pos)
        if m is None:
            break
        chars.append(m.group(1) or m.group(2))
        pos = m.end()
    if chars and body[pos : pos + 1] in ("{", "*", "+", "?"):
        chars.pop()
    return "".join(chars)


def short_inputs(prefix: str) -> list[tuple[str, str]]:
    out = [(f"short_{label}", text) for label, text in NEAR_MISS_UNITS]
    if prefix:
        out += [(f"short_prefix_{label}", prefix + text) for label, text in NEAR_MISS_UNITS]
    return out


def scaled_inputs(prefix: str, which: str) -> list[tuple[str, Callable[[int], str]]]:
    specs: list[tuple[str, str, str, str]] = [
        (f"repeated_{label}", "", text, "") for label, text in NEAR_MISS_UNITS
    ]
    if prefix:
        specs += [
            (f"repeated_prefix_{label}", "", prefix + text, "") for label, text in NEAR_MISS_UNITS
        ]
    if which == FULL:
        specs += SCALED_UNITS
        if prefix:
            specs += [
                ("own_prefix", "", prefix, ""),
                ("own_prefix_digits", "", prefix + "1", ""),
                ("own_prefix_long_digits", "", prefix + "1" * 20 + " ", ""),
            ]

    def build(head: str, unit: str, tail: str) -> Callable[[int], str]:
        return lambda n: head + repeat(unit, n) + tail

    return [(label, build(head, unit, tail)) for label, head, unit, tail in specs]


def mixed_text(size: int) -> str:
    parts: list[str] = []
    for _label, head, unit, tail in SCALED_UNITS:
        parts.append(head + repeat(unit, 150) + tail)
        parts.append(" DE89370400440532013000 alice@example.com 4111111111111111 ")
    for _label, text in NEAR_MISS_UNITS:
        parts.append(repeat(text, 200))
    return repeat("\n".join(parts), size)


# ---------------------------------------------------------------------------
# Child process
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Rule:
    step: int  # the large input is step times the small one
    factor: float  # ok when t(large) < factor * t(small) + slack
    suspect: float  # ratios at or above this are re-measured
    retries: int
    slack: float
    clock: Callable[[], float]
    # Wall time only ever gets inflated (preemption, other processes), so the
    # best run is the truest. CPU time is not inflated that way but is coarse
    # on Windows (about 15.6 ms ticks); one run can read 0 or a whole tick,
    # and only the mean of several runs is unbiased.
    use_mean: bool = False
    small_runs: int = 3
    # With a coarse clock, one timed sample repeats the call until it spans at
    # least this long and reports the mean per call, so a fast call is not read
    # as 0 or as a whole tick.
    min_span: float = 0.0


def _check_growth(
    fn: Callable[[str], Any],
    make: Callable[[int], str],
    n: int,
    slack: float,
    cfg: Config,
    tick: Callable[[], None],
) -> tuple[bool, int, int, float, float]:
    """Return (ok, small, large, t(small), t(large)) for the check that decided."""
    first = _Rule(2, cfg.factor, cfg.suspect, cfg.retries, slack, time.perf_counter)
    ok, tn, t2n = _ratio_check(fn, make, n, first, tick)
    if not ok:
        # Wall time counts the time this process sat preempted while the other
        # probe workers ran, so confirm a flag on this thread's CPU time before
        # reporting it. A real superlinear pattern fails this check too.
        confirm = _Rule(
            2,
            cfg.factor,
            cfg.suspect,
            cfg.retries,
            slack,
            time.thread_time,
            min_span=0.1,
        )
        ok, tn, t2n = _ratio_check(fn, make, n, confirm, tick)
        if not ok:
            return ok, n, 2 * n, tn, t2n
        # A passing confirmation still goes on to the escalation below: load can
        # inflate t(2n) of a sparse quadratic that only 4n vs 16n would show.
    # A ratio that looks superlinear passed, usually because the slack absorbed
    # it. Once t(n) reaches the slack, 4 t(n) and 3 t(n) + slack can be about
    # equal, so noise can pass a quadratic; but 4n vs 16n would then cost about
    # 256 t(n) and overrun the probe timeout. Re-check on CPU time with no slack
    # instead, using the mean of several runs since the thread clock is coarse.
    # Up to 4 slacks, t(n) spans only a few 15.6 ms ticks, so 4x against 3x is
    # too thin a margin: compare n vs 4n (a quadratic shows 16x against 8x,
    # costing 16 t(n)). Beyond that, n vs 2n is precise enough and cheaper.
    if t2n >= cfg.suspect * tn and tn >= slack:
        step, factor, suspect = (
            (cfg.escalate_step, cfg.escalate_factor, cfg.escalate_suspect)
            if tn < 4 * slack
            else (2, cfg.factor, cfg.suspect)
        )
        tight = _Rule(
            step,
            factor,
            suspect,
            cfg.retries,
            0.0,
            time.thread_time,
            use_mean=True,
            small_runs=5,
            min_span=0.1,
        )
        ok, tn, t2n = _ratio_check(fn, make, n, tight, tick)
        return ok, n, step * n, tn, t2n
    # Below the slack, confirm at 4n vs 16n, which stays cheap there.
    if t2n >= cfg.suspect * tn:
        small = cfg.escalate * n
        second = _Rule(
            cfg.escalate_step,
            cfg.escalate_factor,
            cfg.escalate_suspect,
            cfg.escalate_retries,
            cfg.escalate_slack_s,
            time.thread_time,
            use_mean=True,
            small_runs=5,
            min_span=0.1,
        )
        ok, tn, t2n = _ratio_check(fn, make, small, second, tick)
        return ok, small, small * cfg.escalate_step, tn, t2n
    return ok, n, 2 * n, tn, t2n


def _ratio_check(
    fn: Callable[[str], Any],
    make: Callable[[int], str],
    n: int,
    rule: _Rule,
    tick: Callable[[], None],
) -> tuple[bool, float, float]:
    # tick() runs before every timed call, so the parent's timeout applies to
    # one call rather than to all retries of an input together.
    small, large = make(n), make(rule.step * n)

    def timed(text: str) -> float:
        calls = 0
        t0 = rule.clock()
        while True:
            tick()
            fn(text)
            calls += 1
            spent = rule.clock() - t0
            if spent >= rule.min_span or calls >= 64:
                return spent / calls

    def agg(times: list[float]) -> float:
        return sum(times) / len(times) if rule.use_mean else min(times)

    # t(n) uses several runs: an inflated t(n) would hide real growth.
    small_times = [timed(small) for _ in range(rule.small_runs)]
    large_times = [timed(large)]
    tn, t2n = agg(small_times), agg(large_times)
    tries = 1
    # Re-measure failing or borderline results so one scheduler hiccup
    # neither fails nor hides real growth.
    while t2n >= rule.suspect * tn + rule.slack and tries < rule.retries:
        small_times.append(timed(small))
        large_times.append(timed(large))
        tn, t2n = agg(small_times), agg(large_times)
        tries += 1
    return t2n < rule.factor * tn + rule.slack, tn, t2n


def _growth_problem(label: str, small: int, large: int, ts: float, tl: float) -> str:
    return f"{label}: superlinear growth, t(n={small})={ts:.4f}s t(n={large})={tl:.4f}s"


def _pattern_runner(pattern: re.Pattern[str]) -> Callable[[str], Any]:
    def run(text: str) -> None:
        pattern.search(text)
        for _ in pattern.finditer(text):
            pass

    return run


def _run_job(job: Job, cfg: Config, report: Callable[[str], None]) -> list[str]:
    problems: list[str] = []
    if job.kind == SCRUBBER:
        scrubber = Scrubber(detectors=list(get_registry())) if job.payload == "all" else Scrubber()
        ok, small, large, tn, t2n = _check_growth(
            scrubber.scan,
            mixed_text,
            cfg.scrubber_n,
            cfg.scrubber_slack_s,
            cfg,
            lambda: report("mixed"),
        )
        if not ok:
            problems.append(_growth_problem("mixed", small, large, tn, t2n))
        # Long runs of one adversarial unit reach the engine's per-position
        # matchers, which a pattern probe cannot test: they only run anchored
        # at the starts the lanes report.
        for label, make in scaled_inputs("", FULL):
            ok, small, large, tn, t2n = _check_growth(
                scrubber.scan,
                make,
                cfg.n,
                cfg.scrubber_slack_s,
                cfg,
                lambda label=label: report(label),
            )
            if not ok:
                problems.append(_growth_problem(label, small, large, tn, t2n))
        return problems

    pattern = re.compile(job.payload, job.flags)
    run = _pattern_runner(pattern)
    prefix = literal_prefix(job.payload)
    for label, text in short_inputs(prefix):
        report(label)
        run(text)
    for label, make in scaled_inputs(prefix, job.inputs):
        ok, small, large, tn, t2n = _check_growth(
            run, make, cfg.n, cfg.slack_s, cfg, lambda label=label: report(label)
        )
        if not ok:
            problems.append(_growth_problem(label, small, large, tn, t2n))
    return problems


def worker(jobs: list[Job], cfg: Config, conn: Any) -> None:
    # Connection.send writes synchronously. A Queue would hand messages to a
    # feeder thread, which cannot run while the main thread is stuck inside a
    # regex call holding the GIL, so the label of the hung probe would be lost.
    conn.send(("ready", "", ""))
    for job in jobs:

        def report(label: str, job_id: str = job.job_id) -> None:
            conn.send(("probe", job_id, label))

        problems = _run_job(job, cfg, report)
        conn.send(("done", job.job_id, "\n".join(problems)))
    conn.send(("exit", "", ""))
    conn.close()


# ---------------------------------------------------------------------------
# Parent side
# ---------------------------------------------------------------------------


@dataclass
class _Child:
    proc: Any
    conn: Any
    pending: list[Job]
    current: str = ""
    label: str = "(startup)"
    ready: bool = False
    last: float = field(default_factory=time.monotonic)


def run_probes(
    jobs: list[Job],
    *,
    workers: int = 4,
    probe_timeout: float = 10.0,
    startup_timeout: float = 60.0,
    cfg: Config | None = None,
) -> dict[str, Result]:
    """Run every job in spawned children and return a result per job id.

    A child that sends nothing for ``probe_timeout`` seconds is terminated; its
    current job is marked as hung on the last reported input, and a fresh
    child picks up the jobs that were still queued behind it.
    """
    cfg = cfg or Config()
    ctx = mp.get_context("spawn")
    results: dict[str, Result] = {}
    live: list[_Child] = []

    def launch(pending: list[Job]) -> None:
        recv_end, send_end = ctx.Pipe(duplex=False)
        proc = ctx.Process(target=worker, args=(pending, cfg, send_end), daemon=True)
        proc.start()
        send_end.close()
        live.append(_Child(proc=proc, conn=recv_end, pending=list(pending)))

    def retire(child: _Child, reason: str | None, limit: float = 0.0) -> None:
        live.remove(child)
        if reason == "timeout":
            child.proc.terminate()
        child.proc.join(5)
        child.conn.close()
        if reason is None:
            return
        if reason == "timeout":
            problem = f"{child.label}: timed out after {limit:.1f}s"
        else:
            problem = f"{child.label}: child exited with code {child.proc.exitcode}"
        hung = child.current or (child.pending[0].job_id if child.pending else "")
        if not hung:
            # The child died after its last "done" message; nothing was lost.
            return
        results[hung] = Result(hung, ok=False, problems=[problem])
        rest = [j for j in child.pending if j.job_id != hung]
        if rest:
            launch(rest)

    for i in range(workers):
        bucket = jobs[i::workers]
        if bucket:
            launch(bucket)

    while live:
        readable = mp_connection.wait([c.conn for c in live], timeout=0.1)
        for child in list(live):
            if child.conn in readable:
                try:
                    while child.conn.poll():
                        kind, job_id, info = child.conn.recv()
                        child.last = time.monotonic()
                        if kind == "ready":
                            child.ready = True
                        elif kind == "probe":
                            child.current, child.label = job_id, info
                        elif kind == "done":
                            problems = [p for p in info.split("\n") if p]
                            results[job_id] = Result(job_id, ok=not problems, problems=problems)
                            child.pending = [j for j in child.pending if j.job_id != job_id]
                            child.current, child.label = "", "(between jobs)"
                        elif kind == "exit":
                            retire(child, None)
                            break
                except (EOFError, OSError):
                    retire(child, "eof")
                continue
            limit = probe_timeout if child.ready else startup_timeout
            if time.monotonic() - child.last > limit:
                retire(child, "timeout", limit)
    return results
