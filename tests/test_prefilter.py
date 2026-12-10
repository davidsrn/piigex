"""The parse-tree analysis must only ever over-approximate where a pattern can match.

Every condition the engine uses to skip text (first character, previous
character, fixed-offset anchors, the signature) must hold at every position
where the full pattern matches, and the lanes built from them must trigger at
exactly the positions where some pattern matches.
"""

from __future__ import annotations

import random
import re
import sys

import pytest

from piigex import core
from piigex._prefilter import anchors, shape, signature
from piigex.detectors import get_registry

PALETTE = "abkxyzABKXYZ0129_-.$@'\" \n\t" + "\u00e9\u00d1\u0130\u0131\u017f\u212a\u0663\uff11\u00a0"
PALETTE += "\u200b\u200e\u202f"

TRICKY = [
    r"(?i:k)\d",
    r"(?i:[a-c])x",
    r"(?i:\u212a)z",
    r"(?i:\u017f)a",
    r"(?i:[^k])y",
    r"(?i:[\d_]|x)y",
    r"[^a-z0-9]q",
    r"[^\W\d]+!",
    r"[^\D]\.",
    r"\s\w",
    r"\D\S",
    r"\W[^\s]",
    r"[\w.]@",
    r".x",
    r"(?s:.)y",
    r"[^\n]z",
    r"[^a]",
    r"(?<!a)(?<=[bc])d",
    r"(?<=ab)c",
    r"(?<![a-z]\d)e",
    r"(?<!\w)f",
    r"(?<!^)x",
    r"(?<=\d|_)y",
    r"(?<![^a])z",
    r"(?:(?<!x)a|(?<!y)b)\d",
    r"(?:a|b)?c",
    r"a*b",
    r"(?:ab){0}c",
    r"(?:ab){0,2}c",
    r"a{2,}?b",
    r"(x)\1",
    r"(?P<q>['\"])w(?P=q)",
    r"(a)?(?(1)b|c)",
    r"\bword\b",
    r"\Bx",
    r"^start",
    r"end$",
    r"\Ax",
    r"x?",
    r"(?=a)",
    r"(?!a)b",
    r"(?=\d)\w{2}",
    "\u00d1\\d",
    "[0-9A-Z\u00d1]{3}",
    r"[\u0100-\u017f]a",
    r"\d{2,4}-\d",
    r"(?:\d{3}){2}x",
    r"\(?\d{3}\)?",
    r"(?:AB|A[0-9])Z",
    r"(?:a(?:b|c)|d)e",
    r"(?:K\d|[xy]{2})\$",
    r"(?:)a",
    r"(?:a|)b",
    r"(?u:\d)",
    r"(?u:\d)+",
    r"(?u:\d{4})(?![0-9])",
    r"(?u:\w)\d",
    r"(?u:(?<!\s))x",
    r"(?u:[^\W\d])1",
    r"(?a:\w)\d",
    r"(?u:(?a:\d)\w)",
    r"(\d)\d\d",
    r"(\d)\1\1\1",
    r"(?P<n>[ab])c(?P=n)",
    r"(z)?(?(1)\d|[A-Z])x",
    r"(?i)abc",
    r"(?s).x",
]
if sys.version_info >= (3, 11):
    TRICKY += [r"(?>ab|a)c", r"a++b", r"(?>x)y"]


def _texts() -> list[str]:
    rng = random.Random(1729)
    out = ["", "a", "K1", "\u212a1", "ab", "abc", " word ", "start end", "xx", "AZ", "A1Z"]
    out += ["pin \u0661\u0662\u0663\u0664 ok", "\u0663x \u0663\u0663", "code 7777", "bcb aca"]
    out += ["z1x Ax zAx", "ABC aBc", "\u00e91 \u0663\u0663"]
    out += ["".join(rng.choices(PALETTE, k=rng.randint(1, 24))) for _ in range(400)]
    return out


TEXTS = _texts()


def _in(c: str, mask: int, na: bool) -> bool:
    return bool(mask >> ord(c) & 1) if ord(c) < 128 else na


def _check_conditions(source: str, flags: int) -> None:
    rx = re.compile(source, flags)
    sh = shape(source, flags)
    anc = anchors(source, flags)
    sig = signature(source, flags)
    for text in TEXTS:
        for p in range(len(text) + 1):
            m = rx.match(text, p)
            if m is None:
                continue
            where = f"{source!r} at {p} in {text!r}"
            if sh is not None:
                assert p < len(text), where
                assert _in(text[p], sh.first, sh.first_na), where
                if p == 0:
                    assert sh.prev_start, where
                else:
                    assert _in(text[p - 1], sh.prev, sh.prev_na), where
            if anc is not None:
                assert any(p + o < len(text) and _in(text[p + o], mk, na) for o, mk, na in anc), (
                    where
                )
            for k, (mk, na) in enumerate(sig):
                assert p + k < len(text) and _in(text[p + k], mk, na), where


@pytest.mark.parametrize("flags", [re.ASCII, 0, re.ASCII | re.IGNORECASE, re.IGNORECASE])
@pytest.mark.parametrize("source", TRICKY)
def test_conditions_hold_wherever_the_pattern_matches(source: str, flags: int) -> None:
    _check_conditions(source, flags)


def test_conditions_hold_for_every_detector() -> None:
    for det in get_registry().values():
        _check_conditions(det.pattern.pattern, det.pattern.flags)


def _triggers(sources: tuple[str, ...], text: str) -> list[int]:
    lanes = core._lanes(tuple((s, int(re.ASCII)) for s in sources))
    end = len(text) + 1
    out: list[int] = []
    pos = 0
    while pos <= len(text):
        t = min((core._next_trigger(lane, text, pos, end) for lane in lanes), default=end)
        if t >= end:
            break
        out.append(t)
        pos = t + 1
    return out


def _expected(sources: tuple[str, ...], text: str) -> list[int]:
    rxs = [re.compile(s, re.ASCII) for s in sources]
    return [p for p in range(len(text) + 1) if any(rx.match(text, p) for rx in rxs)]


def _source_groups() -> list[tuple[str, ...]]:
    rng = random.Random(31)
    pool = [s for s in TRICKY if "(?i" not in s or "\\u" not in s]
    groups = [tuple(pool[i : i + 6]) for i in range(0, len(pool), 6)]
    groups += [tuple(rng.sample(pool, 9)) for _ in range(6)]
    groups.append(tuple(d.pattern.pattern for d in get_registry().values()))
    return groups


@pytest.mark.parametrize("sources", _source_groups())
def test_lanes_trigger_exactly_where_a_pattern_matches(sources: tuple[str, ...]) -> None:
    texts = TEXTS if len(sources) < 20 else TEXTS[:120]
    for text in texts:
        assert _triggers(sources, text) == _expected(sources, text), (sources, text)
