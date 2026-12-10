from __future__ import annotations

import re
from collections.abc import Callable

from piigex.detectors import register
from piigex.detectors.base import Detector
from piigex.detectors.secrets._keys import KEY, QUALIFIER_GUARD, is_secret_key
from piigex.detectors.secrets._placeholder import is_placeholder, is_pure_placeholder

# KEY=value, KEY: value, "key": "value", 'key' => 'value' where the key names a
# credential. Only the value is redacted (value_group), so the key stays readable.
# A quoted value runs to its closing quote (or the end of the line when unclosed);
# an unquoted one to whitespace or a quote. Values are capped at 4096 characters.
# In key: T = value, both T and the value are judged (secrets_assignment_type).

_CODE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_.]*\((?:\)[;,]?)?"
    r"|[A-Za-z_][A-Za-z0-9_.]*\["
    r"|[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+\[[A-Za-z0-9_]+\][;,]?"
    r"|(?:process\.env|import\.meta\.env|os\.environ|config|settings|secrets|self|this|env|ENV)"
    r"\.[A-Za-z_][A-Za-z0-9_.]*[;,]?",
    re.ASCII,
)

# Types that name no secret: inside an argument list (login(password: str)) and as
# T in key: T = value.
_TYPES = frozenset({"str", "bytes", "int", "bool", "Any", "SecretStr", "SecretBytes"})
_BRACKET = re.compile(r"[()\[\]{}]")
_PARTNER = {")": "(", "]": "[", "}": "{"}
_WORD = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")
# Brackets further back than this on the line are not read; missing an opener
# only keeps more of the value redacted.
_REACH = 4096


def _is_type(value: str) -> bool:
    if value.startswith("Optional[") and value.endswith("]"):
        value = value[9:-1]
    return value in _TYPES


class _Line:
    # Unclosed openers before the key on its line, read once per match.
    def __init__(self, text: str, key: int) -> None:
        lo = max(key - _REACH, 0)
        cut = max(text.rfind("\n", lo, key), text.rfind("\r", lo, key))
        lo = max(lo, cut + 1)
        stacks: dict[str, list[int]] = {"(": [], "[": [], "{": []}
        for b in _BRACKET.finditer(text, lo, key):
            ch = b.group()
            if ch in stacks:
                stacks[ch].append(b.start())
            elif stacks[_PARTNER[ch]]:
                stacks[_PARTNER[ch]].pop()
        self.open = {k: len(v) for k, v in stacks.items()}
        self.in_args = any(_after_identifier(text, lo, i) for i in stacks["("])


def _after_identifier(text: str, lo: int, i: int) -> bool:
    j = i
    while j > lo and text[j - 1] in _WORD:
        j -= 1
    return j < i and not text[j].isdigit()


def _cut(text: str, s: int, e: int, line: _Line) -> int:
    # Trailing closers with no partner in the value, as many of each kind as the
    # line has unclosed openers of that kind before the key.
    depth = {"(": 0, "[": 0, "{": 0}
    unmatched: set[int] = set()
    for b in _BRACKET.finditer(text, s, e):
        ch = b.group()
        if ch in depth:
            depth[ch] += 1
        elif depth[_PARTNER[ch]]:
            depth[_PARTNER[ch]] -= 1
        else:
            unmatched.add(b.start())
    left = dict(line.open)
    while e > s and e - 1 in unmatched and left[_PARTNER[text[e - 1]]]:
        left[_PARTNER[text[e - 1]]] -= 1
        e -= 1
    return e


class AssignmentDetector(Detector):
    name = "secrets_assignment"
    token = "SECRETS_ASSIGNMENT"
    region = "secrets"
    feasibility = "high"
    default_enabled = False
    value_group = "secrets_assignment_value"
    key_aware = True

    pattern = re.compile(
        r"(?<![A-Za-z0-9_.-])" + KEY + QUALIFIER_GUARD + r"\\?[\"']?[ \t]{0,8}"
        r"(?:=>|:=|:[ \t]{0,8}(?P<secrets_assignment_type>[^\s'\"=]{1,4096})[ \t]{1,8}=(?=[ \t])"
        r"|[:=])[ \t]{0,8}"
        r"(?:(?P<secrets_assignment_quote>\\?[\"'])?"
        r"(?:(?i:bearer|basic|token)[ \t]{1,4})?"
        r"(?P<secrets_assignment_value>(?(secrets_assignment_quote)"
        r"(?:(?!(?P=secrets_assignment_quote))(?:[^\r\n\\]|\\[^\r\n])){4,4096}"
        r"|(?![^\s'\"]{4097})[^\s'\"]{3,4095}[^\s'\"\\]))"
        r"(?(secrets_assignment_quote)(?:(?P=secrets_assignment_quote)|(?=\r?\n|$))"
        r"|\\?(?![^\s'\"]))"
        r"|(?(secrets_assignment_type)|(?!)))",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        if _CODE.fullmatch(candidate):
            return False
        if candidate.startswith("{") and candidate.endswith("}"):
            return False
        return not is_placeholder(candidate)

    def _value_spans(
        self, text: str, m: re.Match[str], check: Callable[[str], bool]
    ) -> list[tuple[int, int, bool, bool]]:
        out: list[tuple[int, int, bool, bool]] = []
        line: _Line | None = None
        if m.group("secrets_assignment_type") is not None:
            s, e = m.span("secrets_assignment_type")
            if text[e - 1] in _PARTNER:
                line = _Line(text, m.start())
                e = _cut(text, s, e, line)
            if s < e:
                t = text[s:e]
                ok = not _is_type(t) and check(t)
                out.append((s, e, ok, ok))
        if m.group("secrets_assignment_value") is None:
            return out
        s, e = m.span("secrets_assignment_value")
        if m.group("secrets_assignment_quote") is not None:
            out.append((s, e, check(text[s:e]), True))
            return out
        if text[e - 1] in _PARTNER:
            line = line or _Line(text, m.start())
            e = _cut(text, s, e, line)
            if s == e:
                return out
        value = text[s:e]
        if _is_type(value):
            line = line or _Line(text, m.start())
            if line.in_args:
                out.append((s, e, False, True))
                return out
        out.append((s, e, check(value), True))
        return out

    def match_key(self, key: str) -> bool:
        return is_secret_key(key)

    def validate_keyed(self, value: str) -> bool:
        return not is_pure_placeholder(value)

    def normalize(self, candidate: str) -> str:
        return candidate


register(AssignmentDetector())
