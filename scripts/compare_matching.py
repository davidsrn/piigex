"""Compare what the working tree and a base checkout redact, and how fast.

Both sides run in their own subprocess, each importing piigex from its own ``src``,
on the same fixed-seed corpora: random digits, letters and separators (the noise
corpus of docs/specs/tolerant-matching.md), the mixed, transcript, script and French
corpora of scripts/bench.py, the files under tests/fixtures and the cue corpus of
scripts/gen_cue_corpus.py. No value is printed, only offsets, names and counts.

    python scripts/compare_matching.py --base ../base-checkout
    python scripts/compare_matching.py --base ../base-checkout --bench

The script exits 1 when a character redacted at the base is in clear now, when the
clean() output differs from the base where it must be byte-identical (tests/fixtures,
the cue corpus, the transcript corpus and the script-corpus lines with no foldable
character), or when a false-positive bound fails: on the noise corpus IBAN and NIE
gain no match, cards at most 2 and DNI at most 40 per million characters, and the
fixtures and the cue corpus gain none. It prints the gains per detector.

With --bench it then runs scripts/bench.py from this tree for both sides, five
alternating runs of ``--mb 2 --runs 1 --configs default`` per corpus, and compares
the median MB/s of ``Scrubber().clean`` against the bounds of the spec. The
script_folded corpus is reported without a bound. It then times the fold check on
1 KB of non-ASCII text with no foldable character against ``scan`` of that text.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import random
import statistics
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from pathlib import Path
from types import ModuleType
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
NOISE_SEED = 20261210
NOISE_CHARS = 1_048_576
# Each character with its weight.
NOISE_ALPHABET = [(c, 8) for c in "0123456789"]
NOISE_ALPHABET += [(c, 1) for c in " -.\n\u00a0"]
NOISE_ALPHABET += [(chr(c), 2) for c in range(ord("A"), ord("Z") + 1)]
CORPUS_MB = 1.0
SCRIPT_LINES_MB = 0.3
# Gained matches allowed on the noise corpus, per million characters.
NOISE_BOUNDS = {"intl_iban": 0.0, "es_nie": 0.0, "intl_credit_card": 2.0, "es_dni": 40.0}
NO_GAIN = ("fixtures", "cue")
BYTE_IDENTICAL = ("fixtures", "cue", "transcript")
BENCH_BOUNDS: dict[str, float | None] = {
    "mixed": 0.75,
    "transcript": 0.75,
    "script": 0.70,
    "french": 0.35,
    # Reported only: CJK text with full-width punctuation runs the fold and floor
    # scans like the French corpus.
    "script_folded": None,
}
BENCH_RUNS = 5


def _load(name: str) -> ModuleType:
    path = ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"_compare_{name}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def noise() -> str:
    rng = random.Random(NOISE_SEED)
    chars = [c for c, _ in NOISE_ALPHABET]
    weights = [w for _, w in NOISE_ALPHABET]
    return "".join(rng.choices(chars, weights=weights, k=NOISE_CHARS))


def corpora() -> list[dict[str, Any]]:
    # Each entry: corpus name, text, and whether clean() must equal the base.
    sys.path.insert(0, str(ROOT / "src"))
    bench = _load("bench")
    cue = _load("gen_cue_corpus")
    from piigex._fold import FOLDABLE

    out: list[dict[str, Any]] = [{"corpus": "noise", "text": noise(), "clean": False}]
    out.append({"corpus": "mixed", "text": bench.build_corpus(CORPUS_MB), "clean": False})
    out.append({"corpus": "transcript", "text": bench.build_transcript(CORPUS_MB), "clean": True})
    for line in bench.build_script(SCRIPT_LINES_MB, foldable=True).split("\n"):
        out.append({"corpus": "script", "text": line, "clean": FOLDABLE.search(line) is None})
    out.append({"corpus": "french", "text": bench.build_french(CORPUS_MB), "clean": False})
    for path in sorted((ROOT / "tests" / "fixtures").rglob("*")):
        if path.is_file():
            text = path.read_bytes().decode("utf-8", errors="surrogateescape")
            out.append({"corpus": "fixtures", "text": text, "clean": True})
    out.append({"corpus": "cue", "text": cue.build(), "clean": True})
    return out


def worker(src: str, inp: str, outp: str) -> int:
    import piigex
    from piigex import Scrubber

    here = Path(piigex.__file__).resolve()
    if Path(src).resolve() not in here.parents:
        sys.exit(f"compare_matching: imported piigex from {here}, not from {src}")
    entries = json.loads(Path(inp).read_text(encoding="utf-8", errors="surrogatepass"))
    s = Scrubber()
    results: list[dict[str, Any]] = []
    for entry in entries:
        text = entry["text"]
        spans = [[m.name, m.start, m.end] for m in s.scan(text) if m.valid]
        cleaned = s.clean(text) if entry["clean"] else None
        results.append({"spans": spans, "clean": cleaned})
    Path(outp).write_text(
        json.dumps(results, ensure_ascii=True), encoding="utf-8", errors="surrogatepass"
    )
    return 0


def _run_side(side: Path, inp: Path, outp: Path) -> list[dict[str, Any]]:
    env = dict(os.environ, PYTHONPATH=str(side / "src"))
    cmd = [sys.executable, str(Path(__file__).resolve()), "--worker"]
    cmd += [str(side / "src"), str(inp), str(outp)]
    subprocess.run(cmd, env=env, check=True)
    data: list[dict[str, Any]] = json.loads(outp.read_text(encoding="utf-8"))
    return data


def _covered(spans: list[list[Any]]) -> set[int]:
    out: set[int] = set()
    for _name, s, e in spans:
        out.update(range(s, e))
    return out


def compare(base: Path) -> int:
    entries = corpora()
    with tempfile.TemporaryDirectory() as tmp:
        inp = Path(tmp) / "corpora.json"
        inp.write_text(
            json.dumps(entries, ensure_ascii=True), encoding="utf-8", errors="surrogatepass"
        )
        new = _run_side(ROOT, inp, Path(tmp) / "new.json")
        old = _run_side(base, inp, Path(tmp) / "old.json")
    chars: dict[str, int] = defaultdict(int)
    lost: dict[str, int] = defaultdict(int)
    lost_where: list[str] = []
    gained: dict[str, dict[str, list[int]]] = defaultdict(lambda: defaultdict(lambda: [0, 0]))
    differs: dict[str, int] = defaultdict(int)
    for i, (entry, a, b) in enumerate(zip(entries, old, new, strict=True)):
        corpus = entry["corpus"]
        chars[corpus] += len(entry["text"])
        before = _covered(a["spans"])
        after = _covered(b["spans"])
        missing = before - after
        if missing:
            lost[corpus] += len(missing)
            names = sorted({n for n, s, e in a["spans"] if any(s <= p < e for p in missing)})
            lost_where.append(f"  {corpus} entry {i}: {len(missing)} char(s), base {names}")
        for name, s, e in b["spans"]:
            extra = sum(1 for p in range(s, e) if p not in before)
            if extra:
                gained[corpus][name][0] += 1
                gained[corpus][name][1] += extra
        if entry["clean"] and a["clean"] != b["clean"]:
            differs[corpus] += 1
    failures: list[str] = []
    print(f"Base: {base}")
    print("| Corpus | Characters | Lost | Gained matches | Gained characters |")
    print("|---|---:|---:|---:|---:|")
    for corpus in sorted(chars):
        g = gained[corpus]
        print(
            f"| {corpus} | {chars[corpus]} | {lost[corpus]} | "
            f"{sum(v[0] for v in g.values())} | {sum(v[1] for v in g.values())} |"
        )
    print()
    print("Gains per detector (matches / characters):")
    for corpus in sorted(gained):
        row = ", ".join(f"{n} {m}/{c}" for n, (m, c) in sorted(gained[corpus].items()))
        print(f"  {corpus}: {row or 'none'}")
    if lost_where:
        failures.append("characters redacted at the base are in clear now:")
        failures += lost_where[:20]
    for corpus in BYTE_IDENTICAL + ("script",):
        if differs[corpus]:
            failures.append(f"clean() differs from the base on {differs[corpus]} {corpus} text(s)")
    per_million = 1_000_000 / chars["noise"]
    print()
    print("Noise corpus, gained matches per million characters (bound):")
    for name, bound in NOISE_BOUNDS.items():
        rate = gained["noise"][name][0] * per_million if name in gained["noise"] else 0.0
        ok = rate <= bound
        print(f"  {name}: {rate:.1f} ({bound:g}) {'OK' if ok else 'FAIL'}")
        if not ok:
            failures.append(f"noise corpus: {name} gains {rate:.1f} per million, bound {bound:g}")
    for corpus in NO_GAIN:
        if gained[corpus]:
            failures.append(f"{corpus} gains matches: {sorted(gained[corpus])}")
    print()
    if failures:
        print("FAIL")
        for line in failures:
            print(line)
        return 1
    print("PASS: no character lost, byte-identical where required, bounds met")
    return 0


def _bench_once(side: Path, corpus: str) -> float:
    env = dict(os.environ, PYTHONPATH=str(side / "src"))
    cmd = [sys.executable, str(ROOT / "scripts" / "bench.py"), "--mb", "2", "--runs", "1"]
    cmd += ["--corpus", corpus, "--configs", "default"]
    out = subprocess.run(cmd, env=env, check=True, capture_output=True, text=True).stdout
    for line in out.splitlines():
        if line.startswith("| `Scrubber().clean`"):
            return float(line.split("|")[3])
    raise SystemExit(f"compare_matching: no result line from bench.py:\n{out}")


def fold_check_cost() -> tuple[float, float]:
    # Microseconds for the fold check and for scan on 1 KB of non-ASCII text
    # with no foldable character; medians of 7 runs of 200 calls each.
    sys.path.insert(0, str(ROOT / "src"))
    from piigex import Scrubber
    from piigex._fold import FOLDABLE

    text = ("café 東京 Иван " * 80)[:1000]
    assert not text.isascii() and FOLDABLE.search(text) is None
    s = Scrubber()

    def per_call(fn: Any) -> float:
        times = []
        for _ in range(7):
            t0 = time.perf_counter()
            for _ in range(200):
                fn(text)
            times.append((time.perf_counter() - t0) / 200 * 1e6)
        return statistics.median(times)

    s.scan(text)
    return per_call(lambda t: t.isascii() or FOLDABLE.search(t)), per_call(s.scan)


def bench(base: Path) -> int:
    failures: list[str] = []
    print()
    print(f"Bench: {BENCH_RUNS} alternating runs of bench.py --mb 2 --runs 1 per side")
    print("| Corpus | Base MB/s | New MB/s | Ratio | Bound |")
    print("|---|---:|---:|---:|---:|")
    for corpus, bound in BENCH_BOUNDS.items():
        old: list[float] = []
        new: list[float] = []
        for _ in range(BENCH_RUNS):
            old.append(_bench_once(base, corpus))
            new.append(_bench_once(ROOT, corpus))
        a, b = statistics.median(old), statistics.median(new)
        ratio = b / a
        shown = "-" if bound is None else f"{bound:.2f}"
        print(f"| {corpus} | {a:.2f} | {b:.2f} | {ratio:.2f} | {shown} |")
        sys.stdout.flush()
        if bound is not None and ratio < bound:
            failures.append(f"{corpus}: {ratio:.2f} of base throughput, bound {bound:.2f}")
    check, scan_us = fold_check_cost()
    share = check / scan_us
    print()
    print(f"Fold check on 1 KB of non-ASCII text: {check:.2f} us, scan {scan_us:.1f} us, ")
    print(f"{share:.2%} of scan (bound 2%)")
    if share > 0.02:
        failures.append(f"fold check costs {share:.2%} of scan, bound 2%")
    if failures:
        print("BENCH FAIL")
        for line in failures:
            print(line)
        return 1
    print("BENCH PASS")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--worker"]:
        return worker(*argv[1:4])
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", required=True, type=Path, help="checkout to compare with")
    parser.add_argument("--bench", action="store_true", help="also compare throughput")
    args = parser.parse_args(argv)
    base = args.base.resolve()
    if not (base / "src" / "piigex").is_dir():
        parser.error(f"{base} has no src/piigex")
    rc = compare(base)
    if args.bench:
        rc = bench(base) or rc
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
