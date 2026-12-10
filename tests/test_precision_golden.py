"""Every difference from the M6.6 base output must come from one of R1 to R4.

tests/fixtures/precision/golden.jsonl holds, for each corpus input, the scan
output of the base commit (scripts/precision_golden.py). Each input is scanned
again with the current code and the two outputs are compared match by match.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from functools import lru_cache
from pathlib import Path
from typing import Any

import pytest
from _engine_reference import keyword_distance, keyword_regex

from piigex import Scrubber
from piigex.detectors import get_registry
from piigex.types import Match

GOLDEN = Path(__file__).parent / "fixtures" / "precision" / "golden.jsonl"
CONFIGS = ("default", "secrets")
SA = "secrets_assignment"

Row = tuple[str, int, int, bool]

_TYPES = {"str", "bytes", "int", "bool", "Any", "SecretStr", "SecretBytes"}
_CLOSERS = ")]}"
_IPV4_SKIP_EXAMPLES = "0.0.0.0, 127/8, 224/4, 240/4, contiguous netmasks"
_R4C_VALUE = re.compile(
    r":[ \t]{0,8}[^\s'\"=]{1,4096}[ \t]{1,8}=[ \t]{1,8}(?:\\?[\"'])?"
    r"(?:(?i:bearer|basic|token)[ \t]{1,4})?\Z"
)
_R4C_TYPE_BEFORE = re.compile(r":[ \t]{0,8}\Z")
_R4C_TYPE_AFTER = re.compile(r"[)\]}]*[ \t]{1,8}=(?=[ \t])")


@lru_cache(maxsize=1)
def _golden() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    with GOLDEN.open(encoding="utf-8") as f:
        lines = [json.loads(line) for line in f if line.strip()]
    return lines[0], lines[1:]


def _rows(matches: list[Match]) -> list[Row]:
    return [(m.name, m.start, m.end, m.valid) for m in matches]


def _line_prefix(text: str, start: int) -> str:
    cut = max(text.rfind("\n", 0, start), text.rfind("\r", 0, start))
    return text[cut + 1 : start]


def _is_type(value: str) -> bool:
    if value.startswith("Optional[") and value.endswith("]"):
        value = value[9:-1]
    return value in _TYPES


def _in_args(prefix: str) -> bool:
    # An unclosed "(" right after an identifier.
    stack: list[int] = []
    for i, ch in enumerate(prefix):
        if ch == "(":
            stack.append(i)
        elif ch == ")" and stack:
            stack.pop()
    return any(re.search(r"(?<![A-Za-z0-9_])[A-Za-z_][A-Za-z0-9_]*\Z", prefix[:i]) for i in stack)


def _r1(text: str, b: Row) -> bool:
    s = b[1]
    return (
        b[0] != SA
        and s > 1
        and text[s].isascii()
        and text[s].isdigit()
        and text[s - 1] == "."
        and text[s - 2].isascii()
        and text[s - 2].isdigit()
    )


def _r2(text: str, b: Row) -> bool:
    value = text[b[1] : b[2]]
    if b[0] != "intl_bic" or not value.isalpha():
        return False
    det = get_registry()["intl_bic"]
    return keyword_distance(keyword_regex(tuple(det.context)), text, b[1]) == float("inf")


def _r3(text: str, b: Row) -> bool:
    value = text[b[1] : b[2]]
    if b[0] == "intl_mac":
        hexes = re.sub(r"[:.\-]", "", value).lower()
        return set(hexes) in ({"0"}, {"f"})
    if b[0] != "intl_ipv4":
        return False
    a, b2, c, d = (int(p) for p in value.split("."))
    n = a << 24 | b2 << 16 | c << 8 | d
    inv = n ^ 0xFFFFFFFF
    return n == 0 or a == 127 or a >= 224 or inv & (inv + 1) == 0


def _r4(text: str, b: Row) -> bool:
    # A secrets_assignment value in the type list, inside an argument list or as
    # T before " = ".
    if b[0] != SA:
        return False
    # The value as matched, or with some of its trailing closers cut (R4a).
    value = text[b[1] : b[2]]
    while not _is_type(value):
        if not value or value[-1] not in _CLOSERS:
            return False
        value = value[:-1]
    after_t = _R4C_TYPE_AFTER.match(text, b[1] + len(value)) is not None
    return _in_args(_line_prefix(text, b[1])) or after_t


def _r4c(text: str, n: Row) -> bool:
    prefix = _line_prefix(text, n[1])
    if _R4C_VALUE.search(prefix):
        return True
    return bool(_R4C_TYPE_BEFORE.search(prefix)) and bool(_R4C_TYPE_AFTER.match(text, n[2]))


def _r4a(text: str, n: Row, base: list[Row]) -> bool:
    return any(
        b[0] == SA and b[1] == n[1] and b[2] > n[2] and set(text[n[2] : b[2]]) <= set(_CLOSERS)
        for b in base
    )


def _overlaps(a: Row, b: Row) -> bool:
    return a[1] < b[2] and b[1] < a[2]


def explain(text: str, base: list[Row], new: list[Row]) -> list[str]:
    """Return one message per difference that no rule accounts for."""
    bset, nset = set(base), set(new)
    added = [n for n in new if n not in bset]
    used: set[Row] = set()
    removed: list[Row] = []
    for b in base:
        if b in nset:
            continue
        name, s, e, valid = b
        flip = (name, s, e, False)
        if valid and flip in added:
            removed.append(b)
            used.add(flip)
            continue
        if any(n[0] == name and n[1] == s and (n[2] != e or (n[3] and not valid)) for n in added):
            continue
        if name != SA and any(
            n[0] == SA and n[1] <= s and e <= n[2] and _r4c(text, n) for n in added
        ):
            continue
        removed.append(b)
    problems: list[str] = []
    for b in removed:
        rules = [
            r
            for r, ok in (
                ("R1", _r1(text, b)),
                ("R2", _r2(text, b)),
                ("R3", _r3(text, b)),
                ("R4", _r4(text, b)),
            )
            if ok
        ]
        if len(rules) != 1:
            why = "fits no rule" if not rules else f"fits {', '.join(rules)}"
            problems.append(f"removed {b} {why} (R1 start guard, R2 BIC gate, R3 IPv4/MAC, R4b)")
    for n in added:
        if n in used or any(_overlaps(n, r) for r in removed):
            continue
        if n[0] == SA and (
            _r4a(text, n, base) or _r4c(text, n) or text[n[1] : n[2]].lower() == "password"
        ):
            continue
        problems.append(f"new or changed {n} fits no rule (overlap a removed match, R4a, R4c, R4d)")
    return problems


def compare(
    scans: dict[str, Callable[[str], list[Match]]], rows: list[dict[str, Any]]
) -> list[str]:
    failures: list[str] = []
    for i, row in enumerate(rows, start=2):
        text = row["text"]
        for config in CONFIGS:
            base = [tuple(m) for m in row[config]]
            new = _rows(scans[config](text))
            for problem in explain(text, base, new):  # type: ignore[arg-type]
                failures.append(f"golden line {i} ({config}) {text[:80]!r}: {problem}")
    return failures


def _scans() -> dict[str, Callable[[str], list[Match]]]:
    return {"default": Scrubber().scan, "secrets": Scrubber(detectors=[SA]).scan}


def test_golden_header() -> None:
    header, rows = _golden()
    assert re.fullmatch(r"[0-9a-f]{40}", header["base"])
    assert "M6.6" in header["note"] and "rebased" in header["note"]
    assert header["lists_read"] > 0 and header["lists_skipped"] >= 1
    assert header["inputs"] == len(rows)


def test_golden_differences_follow_the_rules() -> None:
    _header, rows = _golden()
    failures = compare(_scans(), rows)
    assert failures == [], "\n".join(failures[:40])


def test_golden_catches_an_extra_change(monkeypatch: pytest.MonkeyPatch) -> None:
    # Dropping valid es_dni matches is no M6.6 rule, so the comparison must fail.
    _header, rows = _golden()
    picked = [r for r in rows if any(m[0] == "es_dni" and m[3] for m in r["default"])][:20]
    assert picked
    monkeypatch.setattr(type(get_registry()["es_dni"]), "validate", lambda self, c: False)
    failures = compare(_scans(), picked)
    assert failures and all("fits no rule" in f for f in failures)


def test_explain_accepts_each_rule() -> None:
    assert explain("x 1.4111111111111111", [("intl_credit_card", 4, 20, True)], []) == []
    assert explain("DATABASE", [("intl_bic", 0, 8, True)], []) == []
    assert explain("127.0.0.1", [("intl_ipv4", 0, 9, True)], [("intl_ipv4", 0, 9, False)]) == []
    text = "f(password: str)"
    assert explain(text, [(SA, 12, 16, True)], [(SA, 12, 15, False)]) == []
    assert explain("BIC DATABASE", [("intl_bic", 4, 12, True)], []) != []
