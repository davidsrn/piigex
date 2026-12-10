"""Every difference from the M6.6 base output must come from one of R1 to R4.

The golden pins that the default output only changes on purpose. A branch that
changes default output deliberately regenerates it with
``python scripts/precision_golden.py --base <its dev merge-base>`` and adds a rule
here for the change, and the reviewer checks the diff of both.

tests/fixtures/precision/golden.jsonl holds, for each corpus input, the scan
output of the base commit. The scripts/bench.py corpora are rebuilt here and
checked against the sha256 in the header; their lines are not stored. Each input
is scanned again with the current code and the two outputs are compared match
by match.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import sys
from collections.abc import Callable
from functools import lru_cache
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from _engine_reference import keyword_distance, keyword_regex

from piigex import Scrubber, core
from piigex.detectors import _REGISTRY, get_registry
from piigex.detectors.base import Detector
from piigex.types import Match

ROOT = Path(__file__).resolve().parent.parent
GOLDEN = ROOT / "tests" / "fixtures" / "precision" / "golden.jsonl"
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


def _script(name: str) -> ModuleType:
    module = sys.modules.get(f"_script_{name}")
    if module is None:
        spec = importlib.util.spec_from_file_location(
            f"_script_{name}", ROOT / "scripts" / f"{name}.py"
        )
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
    return module


@lru_cache(maxsize=1)
def _golden() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    with GOLDEN.open(encoding="utf-8") as f:
        lines = [json.loads(line) for line in f if line.strip()]
    header, records = lines[0], lines[1:]
    golden = _script("precision_golden")
    hashes, corpus = golden.corpus_lines(_script("bench"))
    if hashes != header["corpora"]:
        raise AssertionError(
            "scripts/bench.py now builds a different corpus than the one the golden was "
            "made from; regenerate it with scripts/precision_golden.py --base <dev merge-base>"
        )
    names = header["names"]

    def unpack(rec: dict[str, Any], key: str) -> list[list[Any]]:
        return [[names[i], s, e, bool(v)] for i, s, e, v in rec.get(key, [])]

    stored = {(r["c"], r["n"]): r for r in records if "c" in r}
    others = {r["t"]: r for r in records if "t" in r}
    rows: list[dict[str, Any]] = []
    for c, n, text in golden.unique_inputs(corpus, list(others)):
        rec = others[text] if c is None else stored.get((c, n), {})
        rows.append({"text": text, "default": unpack(rec, "d"), "secrets": unpack(rec, "s")})
    return header, rows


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


_AFTER_STOP = re.compile(r"[A-Za-z0-9_\-.]", re.ASCII)


def _before_stop(text: str, n: Row) -> bool:
    # An IPv4 or MAC address right before a full stop that ends it (ip 10.0.0.5.):
    # no letter, digit, "_", "-" or "." follows the stop.
    if n[0] not in ("intl_ipv4", "intl_mac") or text[n[2] : n[2] + 1] != ".":
        return False
    return _AFTER_STOP.match(text, n[2] + 1) is None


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
        if any(_before_stop(text, n) and n[1] <= b[1] and b[2] <= n[2] for n in added):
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
        if n in used or any(_overlaps(n, r) for r in removed) or _before_stop(text, n):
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
    assert set(header["corpora"]) == {"mixed", "transcript"}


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


def _picked(rows: list[dict[str, Any]], needle: str) -> list[dict[str, Any]]:
    picked = [r for r in rows if needle in r["text"]][:20]
    assert picked
    return picked


def test_golden_catches_a_wider_span(monkeypatch: pytest.MonkeyPatch) -> None:
    # es_dni also takes the space after the DNI: same start, longer end.
    _header, rows = _golden()
    picked = [
        r
        for r in rows
        if any(
            m[0] == "es_dni" and m[3] and r["text"][m[2] : m[2] + 1] == " " for m in r["default"]
        )
    ][:20]
    assert picked
    cls = type(get_registry()["es_dni"])
    validate = cls.validate
    wide = re.compile(f"(?:{cls.pattern.pattern})(?: (?=\\S))?", cls.pattern.flags)
    monkeypatch.setattr(cls, "pattern", wide)
    monkeypatch.setattr(cls, "validate", lambda self, c: validate(self, c.rstrip()))
    core._bucket.cache_clear()
    core._lanes.cache_clear()
    try:
        failures = compare(_scans(), picked)
    finally:
        core._bucket.cache_clear()
        core._lanes.cache_clear()
    assert failures and all("es_dni" in f and "new or changed" in f for f in failures)


class _TicketDetector(Detector):
    name = "zz_ticket"
    token = "ZZ_TICKET"
    region = "zz"
    feasibility = "high"
    default_enabled = True
    pattern = re.compile(r"(?<![A-Za-z])ticket(?![A-Za-z])", re.ASCII)

    def validate(self, candidate: str) -> bool:
        return True


def test_golden_catches_a_new_match(monkeypatch: pytest.MonkeyPatch) -> None:
    _header, rows = _golden()
    monkeypatch.setitem(_REGISTRY, "zz_ticket", _TicketDetector())
    failures = compare(_scans(), _picked(rows, " ticket "))
    assert failures and all("zz_ticket" in f for f in failures)


def test_golden_rebuilt_corpora_match_the_header() -> None:
    header, _rows = _golden()
    hashes, _lines = _script("precision_golden").corpus_lines(_script("bench"))
    assert hashes == header["corpora"]
    assert all(re.fullmatch(r"[0-9a-f]{64}", h) for h in hashes.values())
    assert hashlib.sha256(b"").hexdigest() not in hashes.values()


def test_explain_accepts_each_rule() -> None:
    assert explain("x 1.4111111111111111", [("intl_credit_card", 4, 20, True)], []) == []
    assert explain("DATABASE", [("intl_bic", 0, 8, True)], []) == []
    assert explain("127.0.0.1", [("intl_ipv4", 0, 9, True)], [("intl_ipv4", 0, 9, False)]) == []
    text = "f(password: str)"
    assert explain(text, [(SA, 12, 16, True)], [(SA, 12, 15, False)]) == []
    assert explain("BIC DATABASE", [("intl_bic", 4, 12, True)], []) != []
    assert explain("ip 10.0.0.5.", [], [("intl_ipv4", 3, 11, True)]) == []
    assert explain("ip 10.0.0.5", [], [("intl_ipv4", 3, 11, True)]) != []


def test_explain_rejects_an_ip_before_a_file_suffix() -> None:
    assert explain("pkg-1.2.3.4.whl", [], [("intl_ipv4", 4, 11, True)]) != []
    assert explain("pkg-1.2.3.4.", [], [("intl_ipv4", 4, 11, True)]) == []


def test_explain_excuses_only_contained_base_matches() -> None:
    text = "ip 10.0.0.5. x"
    inside = ("zz", 6, 8, True)
    across = ("zz", 9, 13, True)
    assert explain(text, [inside], [("intl_ipv4", 3, 11, True)]) == []
    assert explain(text, [across], [("intl_ipv4", 3, 11, True), across]) == []
    assert explain(text, [across], [("intl_ipv4", 3, 11, True)]) != []
