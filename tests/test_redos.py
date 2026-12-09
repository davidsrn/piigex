"""ReDoS guard: every detector pattern must stay fast on adversarial input.

Each detector's compiled pattern runs ``search`` and ``finditer`` over a set of
~20k-character strings built from the alphabets the patterns use (digit runs,
separator-joined digits, letter runs, email and IPv6/MAC shapes, phone
prefixes) plus the detector's own literal prefix repeated. Catastrophic
backtracking shows up as seconds or minutes; the budget is loose enough to be
stable on slow CI runners and tight enough to catch it.
"""

from __future__ import annotations

import re
import time

import pytest

from piigex import Scrubber
from piigex.detectors import get_registry

_SIZE = 20_000
_PER_DETECTOR_BUDGET_S = 0.5
_SCRUBBER_BUDGET_S = 5.0


def _repeat(unit: str, size: int = _SIZE) -> str:
    return (unit * (size // len(unit) + 1))[:size]


_ADVERSARIAL: dict[str, str] = {
    "digits": _repeat("1"),
    "digits_dash": _repeat("1-"),
    "digits_space": _repeat("1 "),
    "digits_dot": _repeat("1."),
    "digits_slash": _repeat("1/"),
    "digits_plus": _repeat("1+"),
    "digit_blocks": _repeat("1" * 31 + " "),
    "upper": _repeat("A"),
    "lower": _repeat("a"),
    "upper_digit": _repeat("A1"),
    "upper_digit_space": _repeat("AB12 "),
    "email": _repeat("a@a."),
    "email_dots": "a@" + _repeat("a.", _SIZE - 3) + "1",
    "email_dashes": "a@" + _repeat("a-", _SIZE - 2),
    "colons": _repeat(":"),
    "hex_colon": _repeat("ff:"),
    "hex_colon_short": _repeat("1:"),
    "ipv6_double_colon": _repeat("ffff::"),
    "ipv6_near_miss": _repeat("1:2:3:4:5:6:7:"),
    "hex_dash": _repeat("ff-"),
    "hex_dot": _repeat("ffff."),
    "ipv4ish": _repeat("1.1.1."),
    "phone_es": _repeat("+34 6"),
    "phone_us": _repeat("+1 (2"),
    "phone_parens": "+1" + _repeat("(", _SIZE - 3) + "x",
    "phone_seps": "+1" + _repeat(" .-()", _SIZE - 2),
}

_LOOKBEHIND = re.compile(r"^\(\?<!(?:\\.|\[(?:\\.|[^\]])*\]|[^)])*\)")
_LITERAL_TOKEN = re.compile(r"\\([+.\-/])|([A-Za-z0-9 @:/-])")


def _literal_prefix(pattern: str) -> str:
    """Return the literal text a pattern starts with, after any lookbehind.

    Only plain characters and escaped punctuation are kept. Anything else
    (classes, groups, quantifiers) ends the prefix; a trailing character that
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


def _inputs_for(pattern: str) -> dict[str, str]:
    inputs = dict(_ADVERSARIAL)
    prefix = _literal_prefix(pattern)
    if prefix:
        inputs["own_prefix"] = _repeat(prefix)
        inputs["own_prefix_digits"] = _repeat(prefix + "1")
        inputs["own_prefix_long_digits"] = _repeat(prefix + "1" * 20 + " ")
    return inputs


def test_literal_prefix_helper() -> None:
    assert _literal_prefix(r"(?<![A-Za-z0-9])CZ\d{8,10}(?![A-Za-z0-9])") == "CZ"
    assert _literal_prefix(r"(?<![A-Za-z0-9+])\+{3}\d{3}") == ""
    assert _literal_prefix(r"(?<![A-Za-z0-9])P\d{8}") == "P"
    assert _literal_prefix(r"(?<!\d)\d{9}(?!\d)") == ""
    assert _literal_prefix(r"(?<![A-Za-z0-9])NL\d{9}B\d{2}") == "NL"


@pytest.mark.parametrize("name", sorted(get_registry()))
def test_detector_pattern_time_budget(name: str) -> None:
    pattern = get_registry()[name].pattern
    timings: dict[str, float] = {}
    for label, text in _inputs_for(pattern.pattern).items():
        t0 = time.perf_counter()
        pattern.search(text)
        for _ in pattern.finditer(text):
            pass
        timings[label] = time.perf_counter() - t0
    total = sum(timings.values())
    worst = max(timings, key=lambda k: timings[k])
    assert total < _PER_DETECTOR_BUDGET_S, (
        f"{name} took {total:.3f}s over adversarial inputs "
        f"(worst: {worst} at {timings[worst]:.3f}s)"
    )


def _mixed_adversarial(size: int) -> str:
    chunk = "\n".join(_ADVERSARIAL.values())
    pieces: list[str] = []
    step = 2_000
    for i in range(0, len(chunk), step):
        pieces.append(chunk[i : i + step])
        pieces.append(" DE89370400440532013000 alice@example.com 4111111111111111 ")
    mixed = "".join(pieces)
    return _repeat(mixed, size)


@pytest.mark.parametrize("all_detectors", [False, True], ids=["default", "all"])
def test_scrubber_scan_time_budget(all_detectors: bool) -> None:
    scrubber = Scrubber(detectors=list(get_registry())) if all_detectors else Scrubber()
    text = _mixed_adversarial(200_000)
    t0 = time.perf_counter()
    matches = scrubber.scan(text)
    elapsed = time.perf_counter() - t0
    assert matches
    assert elapsed < _SCRUBBER_BUDGET_S, f"scan took {elapsed:.3f}s on 200k chars"
