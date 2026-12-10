"""Freeze the scan output of the M6.6 base commit for tests/test_precision_golden.py.

The base commit is checked out into a temporary git worktree, its src goes first
on sys.path, and every corpus input is scanned with Scrubber() and with
Scrubber(detectors=["secrets_assignment"]). The corpus: the scripts/bench.py
mixed and transcript corpora at 0.2 MB each with their default seed (line by
line), the BIC word set bare and as "class WORD:", tests/fixtures/precision/
cases.txt, and every literal VALID_* and INVALID_* list in tests/test_*.py of the
base commit (read with ast, never imported). The bench lines are not stored; the
header keeps a sha256 of each corpus, and a corpus line with no match on either
scrubber is left out.

Run from the repo root; regenerate whenever the branch is rebased onto a newer dev:

    python scripts/precision_golden.py --base <commit>
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "tests" / "fixtures" / "precision" / "golden.jsonl"
CASES = ROOT / "tests" / "fixtures" / "precision" / "cases.txt"
NOTE = (
    "Scan output of the M6.6 base commit, written by scripts/precision_golden.py. "
    "It belongs to M6.6: regenerate it whenever the branch is rebased onto a newer dev."
)
BIC_WORDS = (  # noqa: SIM905
    "ACTIVITY ARGUMENT BINDINGS CONTROLS CUSTOMER DATABASE DEADLINE DOCUMENT FILENAME "
    "HEADLINE HOMEPAGE HOSTNAME LANGUAGE MESSAGES MODIFIED MONITORS OPERATOR PACKAGES "
    "PIPELINE PLATFORM PROPERTY REDIRECT REGISTER RELEASED REQUESTS SETTINGS SNAPSHOT "
    "SUBJECTS SUPPLIER TEMPLATE TERMINAL UNSIGNED UPLOADED USERNAME WARNINGS"
).split()


def read_cases(path: Path) -> list[str]:
    # One input per line; a literal \u00a0 stands for a no-break space.
    lines = path.read_text(encoding="utf-8").splitlines()
    return [line.replace("\\u00a0", "\u00a0") for line in lines if line]


def literal_lists(tests: Path) -> tuple[list[str], int, int]:
    # Strings in module-level VALID_* and INVALID_* literals; a list that is not a
    # literal (VALID_BICS = _valid_bics()) is skipped.
    out: list[str] = []
    read = skipped = 0
    for path in sorted(tests.glob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.Assign):
                targets, value = node.targets, node.value
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                targets, value = [node.target], node.value
            else:
                continue
            names = [t.id for t in targets if isinstance(t, ast.Name)]
            if not any(n.startswith(("VALID_", "INVALID_")) for n in names):
                continue
            try:
                items = ast.literal_eval(value)
            except ValueError:
                skipped += 1
                continue
            if not isinstance(items, (list, tuple)):
                skipped += 1
                continue
            read += 1
            for item in items:
                parts = item if isinstance(item, (list, tuple)) else [item]
                out.extend(p for p in parts if isinstance(p, str))
    return out, read, skipped


# The bench corpora are not stored: the test rebuilds them and checks these hashes.
CORPORA = (("mixed", "build_corpus"), ("transcript", "build_transcript"))
CORPUS_MB = 0.2


def corpus_lines(bench: Any) -> tuple[dict[str, str], list[tuple[str, int, str]]]:
    # (sha256 of each corpus, then (corpus, line number, line) for every line)
    hashes: dict[str, str] = {}
    lines: list[tuple[str, int, str]] = []
    for name, build in CORPORA:
        text = getattr(bench, build)(CORPUS_MB)
        hashes[name] = hashlib.sha256(text.encode("utf-8")).hexdigest()
        lines.extend((name, i, line) for i, line in enumerate(text.split("\n")))
    return hashes, lines


def unique_inputs(
    lines: list[tuple[str, int, str]], others: list[str]
) -> list[tuple[str | None, int, str]]:
    # Corpus lines first, then the other inputs; each text once, empty ones dropped.
    seen: set[str] = set()
    out: list[tuple[str | None, int, str]] = []
    for corpus, n, text in [*lines, *((None, -1, t) for t in others)]:
        if text and text not in seen:
            seen.add(text)
            out.append((corpus, n, text))
    return out


def _emit(tree: Path, sha: str, out: Path, cases: Path) -> None:
    sys.path.insert(0, str(tree / "scripts"))
    sys.path.insert(0, str(tree / "src"))
    import bench

    import piigex
    from piigex import Scrubber

    if not Path(piigex.__file__).resolve().is_relative_to(tree.resolve()):
        raise SystemExit(f"piigex was imported from {piigex.__file__}, not from the base tree")
    hashes, lines = corpus_lines(bench)
    others: list[str] = []
    for word in BIC_WORDS:
        others.extend([word, f"class {word}:"])
    others.extend(read_cases(cases))
    listed, read, skipped = literal_lists(tree / "tests")
    others.extend(listed)
    unique = unique_inputs(lines, others)
    default = Scrubber()
    secrets = Scrubber(detectors=["secrets_assignment"])

    # A match is stored as [name index, start, end, valid as 0 or 1].
    names = sorted(d.name for d in default._detectors + secrets._detectors)
    index = {name: i for i, name in enumerate(names)}

    def rows(s: Scrubber, text: str) -> list[list[int]]:
        return [[index[m.name], m.start, m.end, int(m.valid)] for m in s.scan(text)]

    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8", newline="\n") as f:
        header = {
            "base": sha,
            "note": NOTE,
            "lists_read": read,
            "lists_skipped": skipped,
            "inputs": len(unique),
            "corpus_mb": CORPUS_MB,
            "corpora": hashes,
            "names": names,
        }
        f.write(json.dumps(header, ensure_ascii=True) + "\n")
        for corpus, n, text in unique:
            d, sec = rows(default, text), rows(secrets, text)
            if corpus is None:
                line: dict[str, Any] = {"t": text}
            elif d or sec:
                line = {"c": corpus, "n": n}
            else:
                continue
            if d:
                line["d"] = d
            if sec:
                line["s"] = sec
            f.write(json.dumps(line, ensure_ascii=True, separators=(",", ":")) + "\n")


def _git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout.strip()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="write the M6.6 precision golden file")
    parser.add_argument("--base", required=True, help="the dev commit the branch starts from")
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument("--cases", type=Path, default=CASES)
    parser.add_argument("--emit", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.emit is not None:
        _emit(args.emit, args.base, args.out, args.cases)
        return 0
    sha = _git("rev-parse", "--verify", f"{args.base}^{{commit}}")
    tmp = Path(tempfile.mkdtemp(prefix="piigex-golden-"))
    tree = tmp / "base"
    _git("worktree", "add", "--detach", str(tree), sha)
    try:
        subprocess.run(
            [
                sys.executable,
                str(Path(__file__).resolve()),
                "--emit",
                str(tree),
                "--base",
                sha,
                "--out",
                str(args.out.resolve()),
                "--cases",
                str(args.cases.resolve()),
            ],
            cwd=tree,
            check=True,
        )
    finally:
        _git("worktree", "remove", "--force", str(tree))
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"wrote {args.out} from {sha}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
