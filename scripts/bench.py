"""Throughput benchmark for piigex.

Builds a deterministic synthetic corpus (prose, log lines and JSON-like lines
with embedded identifiers) and reports MB/s for a few Scrubber configurations.
Not part of the package and not run by the test suite.

Run from the repo root:

    python scripts/bench.py            # 10 MB corpus, 3 runs per case
    python scripts/bench.py --mb 2 --runs 1
    python scripts/bench.py --profile  # cProfile top 10 of one Scrubber().scan

1 MB here is 1,000,000 bytes. The corpus is ASCII, so bytes equal characters.
"""

from __future__ import annotations

import argparse
import cProfile
import io
import platform
import pstats
import random
import statistics
import sys
import time
from collections.abc import Callable

from piigex import Scrubber
from piigex.detectors import get_detectors, get_registry

SEED = 20261209

SAMPLES: list[str] = [
    "DE89370400440532013000",
    "GB29NWBK60161331926819",
    "ES9121000418450200051332",
    "ES91 2100 0418 4502 0005 1332",
    "alice@example.com",
    "bob.smith+billing@example.org",
    "12345678Z",
    "4111111111111111",
    "4111 1111 1111 1111",
    "192.168.10.24",
]

WORDS = (  # noqa: SIM905
    "the a an customer account payment invoice order shipment request support "
    "agent ticket reference please confirm update address contact number email "
    "transfer balance due date review approved pending refund team meeting notes "
    "follow up next week thanks regards issue resolved escalated priority low high"
).split()

LOG_LEVELS = ["INFO", "DEBUG", "WARN", "ERROR"]
SERVICES = ["api", "billing", "auth", "worker", "gateway"]
JSON_KEYS = ["user", "note", "status", "ref", "contact", "message"]


def _sentence(rng: random.Random) -> str:
    n = rng.randint(6, 18)
    words = [rng.choice(WORDS) for _ in range(n)]
    if rng.random() < 0.3:
        words.insert(rng.randint(0, n), rng.choice(SAMPLES))
    return " ".join(words).capitalize() + "."


def _prose_line(rng: random.Random) -> str:
    return " ".join(_sentence(rng) for _ in range(rng.randint(1, 4)))


def _log_line(rng: random.Random) -> str:
    ts = (
        f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}T"
        f"{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:{rng.randint(0, 59):02d}Z"
    )
    level = rng.choice(LOG_LEVELS)
    service = rng.choice(SERVICES)
    msg = " ".join(rng.choice(WORDS) for _ in range(rng.randint(3, 10)))
    extra = f" value={rng.choice(SAMPLES)}" if rng.random() < 0.25 else ""
    return (
        f"{ts} {level} [{service}] req={rng.randint(10000, 99999)} "
        f"ms={rng.randint(1, 2000)} {msg}{extra}"
    )


def _json_line(rng: random.Random) -> str:
    fields = []
    for key in rng.sample(JSON_KEYS, rng.randint(2, 5)):
        if rng.random() < 0.3:
            value = rng.choice(SAMPLES)
        else:
            value = " ".join(rng.choice(WORDS) for _ in range(rng.randint(1, 6)))
        fields.append(f'"{key}": "{value}"')
    fields.append(f'"id": {rng.randint(1, 10**6)}')
    return "{" + ", ".join(fields) + "}"


def build_corpus(mb: float, seed: int = SEED) -> str:
    rng = random.Random(seed)
    target = int(mb * 1_000_000)
    makers = [_prose_line, _log_line, _json_line]
    lines: list[str] = []
    size = 0
    while size < target:
        line = rng.choice(makers)(rng)
        lines.append(line)
        size += len(line) + 1
    return "\n".join(lines)[:target]


def _check_samples() -> None:
    scrubber = Scrubber()
    missing = [s for s in SAMPLES if not any(m.valid for m in scrubber.scan(f" {s} "))]
    if missing:
        sys.exit(f"bench: samples not detected by the default Scrubber: {missing}")


def _time_runs(fn: Callable[[str], object], text: str, runs: int) -> tuple[list[float], object]:
    times: list[float] = []
    result: object = None
    for _ in range(runs):
        t0 = time.perf_counter()
        result = fn(text)
        times.append(time.perf_counter() - t0)
    return times, result


def _profile(scrubber: Scrubber, text: str, size_mb: float) -> None:
    profiler = cProfile.Profile()
    profiler.enable()
    scrubber.scan(text)
    profiler.disable()
    out = io.StringIO()
    stats = pstats.Stats(profiler, stream=out)
    print(f"cProfile of Scrubber().scan on {size_mb:.2f} MB, sorted by own time:")
    stats.sort_stats("tottime").print_stats(10)
    print(out.getvalue())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="piigex throughput benchmark")
    parser.add_argument("--mb", type=float, default=10.0, help="corpus size in MB")
    parser.add_argument("--runs", type=int, default=3, help="timed runs per case")
    parser.add_argument(
        "--profile",
        action="store_true",
        help="profile one Scrubber().scan and print the top 10 functions instead of timing",
    )
    args = parser.parse_args(argv)
    if args.mb <= 0 or args.runs < 1:
        parser.error("--mb must be positive and --runs at least 1")

    _check_samples()
    text = build_corpus(args.mb)
    size_mb = len(text.encode("utf-8")) / 1_000_000

    default = Scrubber()
    if args.profile:
        _profile(default, text, size_mb)
        return 0
    stable = Scrubber(stable_tokens=True)
    everything = Scrubber(detectors=sorted(get_registry()))
    n_default = len(get_detectors())
    n_all = len(get_registry())

    cases: list[tuple[str, Callable[[str], object]]] = [
        (f"`Scrubber().clean` ({n_default} detectors)", default.clean),
        ("`Scrubber(stable_tokens=True).clean`", stable.clean),
        (f"`Scrubber(detectors=<all>).clean` ({n_all} detectors)", everything.clean),
        ("`Scrubber().scan`", default.scan),
    ]
    valid_matches = 0

    print(
        f"Corpus: {size_mb:.2f} MB, {text.count(chr(10)) + 1} lines, "
        f"seed {SEED}, {args.runs} runs per case. "
        f"Python {platform.python_version()} on {platform.system()} {platform.release()}."
    )
    print()
    print("| Case | Best MB/s | Median MB/s | Best time (s) |")
    print("|---|---:|---:|---:|")
    for label, fn in cases:
        times, result = _time_runs(fn, text, args.runs)
        if isinstance(result, list):
            valid_matches = len([m for m in result if m.valid])
        best = min(times)
        median = statistics.median(times)
        print(f"| {label} | {size_mb / best:.2f} | {size_mb / median:.2f} | {best:.2f} |")
        sys.stdout.flush()
    print()
    print(f"Valid default Scrubber matches in the corpus: {valid_matches}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
