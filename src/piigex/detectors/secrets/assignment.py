from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Callable
from typing import Any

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
_LINE_BRACKET = re.compile(r"[()\[\]{}\r\n]")
_PARTNER = {")": "(", "]": "[", "}": "{"}
_WORD = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")


def _is_type(value: str) -> bool:
    if value.startswith("Optional[") and value.endswith("]"):
        value = value[9:-1]
    return value in _TYPES


class _Lines:
    # The bracket state of one text, read forward once per scan. Keys come in
    # increasing order, so the cost is linear in the text; open holds the
    # unclosed openers before the last key, calls how many of the unclosed "("
    # follow an identifier (an argument list).
    def __init__(self, text: str) -> None:
        self.text = text
        self.events = [(b.start(), b.group()) for b in _LINE_BRACKET.finditer(text)]
        self.i = 0
        self.pos = 0
        self._reset(0)

    def at(self, key: int) -> _Lines:
        if key < self.pos:
            text = self.text
            line = max(text.rfind("\n", 0, key), text.rfind("\r", 0, key)) + 1
            self._reset(line)
            self.i = bisect_left(self.events, (line, ""))
        events = self.events
        i = self.i
        n = len(events)
        stacks = self.open
        while i < n and events[i][0] < key:
            p, ch = events[i]
            i += 1
            if ch in stacks:
                call = ch == "(" and _after_identifier(self.text, self.line, p)
                stacks[ch].append(call)
                self.calls += call
            elif ch in _PARTNER:
                stack = stacks[_PARTNER[ch]]
                if stack:
                    self.calls -= stack.pop()
            else:
                self._reset(p + 1)
                stacks = self.open
        self.i = i
        self.pos = key
        return self

    def _reset(self, line: int) -> None:
        self.line = line
        self.open: dict[str, list[bool]] = {"(": [], "[": [], "{": []}
        self.calls = 0


def _after_identifier(text: str, lo: int, i: int) -> bool:
    j = i
    while j > lo and text[j - 1] in _WORD:
        j -= 1
    return j < i and not text[j].isdigit()


def _cut(text: str, s: int, e: int, lines: _Lines) -> int:
    # Trailing closers with no partner in the value, as many of each kind as the
    # line has unclosed openers of that kind before the key.
    if not lines.open[_PARTNER[text[e - 1]]]:
        return e
    value = text[s:e]
    unmatched: set[int] | None = None
    if "(" in value or "[" in value or "{" in value:
        unmatched = set()
        depth = {"(": 0, "[": 0, "{": 0}
        for b in _BRACKET.finditer(text, s, e):
            ch = b.group()
            if ch in depth:
                depth[ch] += 1
            elif depth[_PARTNER[ch]]:
                depth[_PARTNER[ch]] -= 1
            else:
                unmatched.add(b.start())
    used = {")": 0, "]": 0, "}": 0}
    while e > s:
        ch = text[e - 1]
        opener = _PARTNER.get(ch)
        if opener is None or (unmatched is not None and e - 1 not in unmatched):
            break
        if used[ch] >= len(lines.open[opener]):
            break
        used[ch] += 1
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
        self, text: str, m: re.Match[str], check: Callable[[str], bool], memo: dict[str, Any]
    ) -> list[tuple[int, int, bool, bool]]:
        out: list[tuple[int, int, bool, bool]] = []
        regs = m.regs
        s, e = regs[_TYPE]
        if s >= 0:
            if text[e - 1] in _PARTNER:
                e = _cut(text, s, e, _lines(memo, text, m.start()))
            if s < e:
                t = text[s:e]
                ok = not _is_type(t) and check(t)
                out.append((s, e, ok, ok))
        s, e = regs[_VALUE]
        if s < 0:
            return out
        if regs[_QUOTE][0] >= 0:
            out.append((s, e, check(text[s:e]), True))
            return out
        if text[e - 1] in _PARTNER:
            e = _cut(text, s, e, _lines(memo, text, m.start()))
            if s == e:
                return out
        value = text[s:e]
        if _is_type(value) and _lines(memo, text, m.start()).calls:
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


_GROUPS = AssignmentDetector.pattern.groupindex
_TYPE = _GROUPS["secrets_assignment_type"]
_QUOTE = _GROUPS["secrets_assignment_quote"]
_VALUE = _GROUPS["secrets_assignment_value"]


def _lines(memo: dict[str, Any], text: str, key: int) -> _Lines:
    lines = memo.get("lines")
    if lines is None:
        lines = memo["lines"] = _Lines(text)
    assert isinstance(lines, _Lines)
    return lines.at(key)


register(AssignmentDetector())
