"""Probe harness for the ReDoS tests.

Probes run in spawned child processes so that a pattern with catastrophic
backtracking is killed on a timeout instead of hanging the test run. Each
child reports progress on a pipe (job id and input label before every probe),
which lets the parent name the detector and the input that hung.

Two checks run per job:

- Short near-miss inputs (24 characters that almost match, then ``!``) run
  first. Exponential patterns hang on these and hit the timeout.
- Scaled inputs run at size n and 2n. A linear pattern takes about twice as
  long at 2n; ``t2n >= 3 * tn + slack`` flags quadratic or worse growth. The
  ratio does not depend on how fast or loaded the machine is.
"""

from __future__ import annotations

import multiprocessing as mp
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from multiprocessing import connection as mp_connection
from typing import Any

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


def _timed(fn: Callable[[str], Any], text: str) -> float:
    t0 = time.perf_counter()
    fn(text)
    return time.perf_counter() - t0


def _check_growth(
    fn: Callable[[str], Any],
    make: Callable[[int], str],
    n: int,
    slack: float,
    cfg: Config,
    tick: Callable[[], None],
) -> tuple[bool, float, float]:
    # tick() runs before every timed call, so the parent's timeout applies to
    # one call rather than to all retries of an input together.
    small, large = make(n), make(2 * n)

    def timed(text: str) -> float:
        tick()
        return _timed(fn, text)

    # t(n) is the best of two runs: an inflated t(n) would hide real growth.
    tn = min(timed(small), timed(small))
    t2n = timed(large)
    tries = 1
    # Re-measure failing or borderline results, keeping the best time of each
    # size, so one scheduler hiccup neither fails nor hides real growth.
    while t2n >= cfg.suspect * tn + slack and tries < cfg.retries:
        tn = min(tn, timed(small))
        t2n = min(t2n, timed(large))
        tries += 1
    return t2n < cfg.factor * tn + slack, tn, t2n


def _pattern_runner(pattern: re.Pattern[str]) -> Callable[[str], Any]:
    def run(text: str) -> None:
        pattern.search(text)
        for _ in pattern.finditer(text):
            pass

    return run


def _run_job(job: Job, cfg: Config, report: Callable[[str], None]) -> list[str]:
    problems: list[str] = []
    if job.kind == SCRUBBER:
        from piigex import Scrubber
        from piigex.detectors import get_registry

        scrubber = Scrubber(detectors=list(get_registry())) if job.payload == "all" else Scrubber()
        ok, tn, t2n = _check_growth(
            scrubber.scan,
            mixed_text,
            cfg.scrubber_n,
            cfg.scrubber_slack_s,
            cfg,
            lambda: report("mixed"),
        )
        if not ok:
            problems.append(f"mixed: superlinear growth, t(n)={tn:.4f}s t(2n)={t2n:.4f}s")
        return problems

    pattern = re.compile(job.payload, job.flags)
    run = _pattern_runner(pattern)
    prefix = literal_prefix(job.payload)
    for label, text in short_inputs(prefix):
        report(label)
        run(text)
    for label, make in scaled_inputs(prefix, job.inputs):
        ok, tn, t2n = _check_growth(
            run, make, cfg.n, cfg.slack_s, cfg, lambda label=label: report(label)
        )
        if not ok:
            problems.append(f"{label}: superlinear growth, t(n)={tn:.4f}s t(2n)={t2n:.4f}s")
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

    def retire(child: _Child, problem: str | None) -> None:
        live.remove(child)
        if problem is not None:
            child.proc.terminate()
        child.proc.join(5)
        child.conn.close()
        if problem is None:
            return
        hung = child.current or child.pending[0].job_id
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
                    retire(child, f"{child.label}: child exited with code {child.proc.exitcode}")
                continue
            limit = probe_timeout if child.ready else startup_timeout
            if time.monotonic() - child.last > limit:
                retire(child, f"{child.label}: timed out after {limit:.1f}s")
    return results
