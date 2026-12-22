from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Callable
from typing import Any

from piigex.detectors import register
from piigex.detectors.base import EOL, VALUE_CAP, Detector
from piigex.detectors.secrets._keys import KEY, QUALIFIER_GUARD, is_secret_key
from piigex.detectors.secrets._placeholder import is_placeholder, is_pure_placeholder

# KEY=value, KEY: value, "key": "value", 'key' => 'value' where the key names a
# credential. Only the value is redacted (value_group), so the key stays readable.
# A quoted value runs to its closing quote (or the end of the line when unclosed);
# an unquoted one to whitespace or a quote. Values are capped at 4096 characters.
# In key: T = value, both T and the value are judged (secrets_assignment_type);
# key: T=value reads the same when a quote follows "=", or a letter or opener
# inside an argument list (secrets_assignment_tight). A value that is an
# expression has each string literal in it judged instead (_expression).

_HEAD = (
    r"(?<![A-Za-z0-9_.-])" + KEY + QUALIFIER_GUARD + r"\\?[\"']?[ \t]{0,8}"
    r"(?:=>|:=|:[ \t]{0,8}(?P<secrets_assignment_type>[^\s'\"=]{1,4096})"
    r"(?:[ \t]{1,8}=(?=[ \t])|=(?=[bBrRuUfF]{0,2}[\"'])|(?P<secrets_assignment_tight>=)"
)
_TIGHT_ANY = r"(?=[A-Za-z\[({]))"
_TIGHT_NONE = r"(?!))"
_ANY = r"(?=\S)"


def _pattern(tight: str, fallback: str) -> str:
    return (
        _HEAD + tight + r"|[:=])[ \t]{0,8}(?P<secrets_assignment_at>)"
        r"(?:(?P<secrets_assignment_quote>\\?[\"'])?"
        r"(?:(?i:bearer|basic|token)[ \t]{1,4})?"
        r"(?P<secrets_assignment_value>(?(secrets_assignment_quote)"
        r"(?:(?!(?P=secrets_assignment_quote))(?:[^\r\n\\]|\\[^\r\n])){4,4096}"
        r"|(?![^\s'\"]{4097})[^\s'\"]{3,4095}[^\s'\"\\]))"
        r"(?(secrets_assignment_quote)(?:(?P=secrets_assignment_quote)|(?=\r?\n|$))"
        r"|\\?(?![^\s'\"]))"
        r"|(?(secrets_assignment_type)|" + fallback + r"))"
    )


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


# Expression values (calls, joined strings, typed code): _read walks one value
# once, _decide picks the spans.
_TOKEN = re.compile(r"[\"'`()\[\]{},;\r\n]|[ \t](?:#|//)")
_QUOTE_CH = re.compile(r"[\"'`\r\n]")
_ITEM = re.compile(r"[A-Za-z0-9_$@.\\']+|[-+*/%<>=!&|^~?:]+|\S")
_SPACE = re.compile(r"\s")
_BODY = {
    q: re.compile(r"(?:(?!" + re.escape(q) + r")(?:[^\r\n\\]|\\[^\r\n]))*")
    for q in ('"', "'", "`", '\\"', "\\'", "\\`")
}
_LITERAL = re.compile(
    r"(?P<q>\\?[\"'`])(?:(?i:bearer|basic|token)[ \t]{1,4})?"
    r"(?P<v>(?:(?!(?P=q))(?:[^\r\n\\]|\\[^\r\n])){4,4096})(?P=q)"
)
_KWARG = re.compile(r"[ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*")
_OPWORDS = frozenset(
    {"or", "and", "not", "in", "is", "if", "else", "for", "lambda", "await", "new"}
    | {"typeof", "instanceof", "void", "delete", "yield", "as"}
)
_LOOKUP = frozenset({"get", "getenv", "fetch", "read", "getpass", "input", "prompt"})
_PREFIX = frozenset("bBrRuUfF")
_CLOSER = {"(": ")", "[": "]", "{": "}"}
_CAP = VALUE_CAP

_Spans = list[tuple[int, int, bool, bool]]


class _Frame:
    __slots__ = ("arg", "closer", "first", "kind", "lits", "lookup", "other")

    def __init__(self, closer: str, kind: str, lookup: bool, arg: int) -> None:
        self.closer = closer
        self.kind = kind
        self.lookup = lookup
        self.arg = arg
        self.first = True
        self.lits: list[_Lit] = []
        self.other = False


class _Lit:
    __slots__ = ("key", "quote", "start")

    def __init__(self, start: int, quote: int) -> None:
        self.start = start
        self.quote = quote
        self.key = False


class _Value:
    __slots__ = ("capped", "end", "fail", "first", "items", "lits", "plain", "prose", "seen")

    def __init__(self) -> None:
        self.lits: list[_Lit] = []
        self.end = 0
        self.fail = False
        self.capped = False
        self.prose = False
        self.seen = False
        self.plain = False
        self.items = 0
        self.first = ""


def _word(c: str) -> bool:
    return c in _WORD


def _line_end(text: str, i: int, limit: int) -> int:
    e = EOL.search(text, i, limit)
    return limit if e is None else e.start()


def _read(text: str, v: int, limit: int, grammar: bool) -> _Value:
    # Depth 0 must read as operands joined by operators; prose marks where it
    # does not. fail: a quote or bracket still open at the line end or the
    # cap, or a mismatched closer (end then runs to the line end or the cap).
    r = _Value()
    n = len(text)
    limit = min(limit, n)
    frames: list[_Frame] = []
    lits = r.lits
    pos = v
    expect = True
    last_lit = False
    last_end = -1
    first_op = ""
    head = False
    brk = 0

    def gap(lo: int, hi: int) -> bool:
        # False when an item breaks the grammar; brk is where it starts.
        nonlocal expect, last_lit, last_end, first_op, brk
        if lo >= hi:
            return True
        if frames:
            if text[lo:hi].strip():
                frames[-1].other = True
            return True
        if not grammar:
            return True
        for it in _ITEM.finditer(text, lo, hi):
            w = it.group()
            r.items += 1
            if w[0] in "-+*/%<>=!&|^~?:" or w in _OPWORDS:
                first_op = first_op or w
                r.seen = True
                expect = True
                last_lit = False
            elif expect or it.start() != last_end:
                if not expect:
                    brk = it.start()
                    return False
                expect = False
                last_lit = False
                if not r.first:
                    r.first = "word"
                    r.plain = True
            last_end = it.end()
        return True

    def stop(end: int, fail: bool = False, prose: bool = False) -> _Value:
        r.end = end
        r.fail = fail
        r.prose = prose
        return r

    while True:
        # Tokens are searched in chunks so that prose stops the read early.
        # A chunk ends at whitespace, so no item is split in two.
        t = None
        while pos < limit:
            hi = pos + 256
            if hi < limit:
                s = _SPACE.search(text, hi, limit)
                hi = limit if s is None else s.start()
            else:
                hi = limit
            t = _TOKEN.search(text, pos, hi)
            if t is not None or hi == limit:
                break
            if not gap(pos, hi):
                return stop(brk, prose=True)
            pos = hi
        if t is None:
            end = max(pos, limit)
            if not gap(pos, end):
                return stop(brk, prose=True)
            r.capped = end < n and text[end] not in "\r\n"
            return stop(end, bool(frames))
        p = t.start()
        ch = t.group()
        start = p
        esc = False
        if ch in "\"'`":
            j = p
            while j > v and p - j < 2 and text[j - 1] in _PREFIX:
                j -= 1
            if j < p and (j == v or not _word(text[j - 1])):
                start = j
            elif p > v and text[p - 1] == "\\":
                start = p - 1
                esc = True
            elif ch == "'" and p > v and _word(text[p - 1]):
                if not gap(pos, p):
                    return stop(brk, prose=True)
                if not frames:
                    last_end = p + 1
                pos = p + 1
                continue
        if not gap(pos, start):
            return stop(brk, prose=True)
        if ch in "\"'`":
            delim = "\\" + ch if esc else ch
            bm = _BODY[delim].match(text, p + 1)
            be = bm.end() if bm else p + 1
            closed = text.startswith(delim, be)
            end = be + len(delim) if closed else be
            lit = _Lit(start, start if esc else p)
            if frames:
                if head:
                    r.plain = False
                f = frames[-1]
                if f.kind == "{" and not text[f.arg : start].strip():
                    k = end
                    while k < n and text[k] in " \t":
                        k += 1
                    lit.key = k < n and text[k] == ":"
                elif f.lookup and f.first and not _KWARG.fullmatch(text, f.arg, start):
                    lit.key = True
                    f.first = False
                f.lits.append(lit)
            else:
                r.items += 1
                if not r.first:
                    r.first = "tick" if ch == "`" and start == v else "lit"
                elif grammar and not expect and not last_lit:
                    return stop(start, prose=True)
                expect = False
                last_lit = True
                last_end = end
            lits.append(lit)
            r.seen = True
            if not closed:
                return stop(_line_end(text, be, n), True)
            pos = end
            continue
        if ch in "([{":
            if frames:
                frames[-1].other = True
            else:
                r.items += 1
                if p == last_end and not expect:
                    if ch != "{" and not first_op and r.first == "word":
                        # A word called keeps nothing; one subscripted keeps its
                        # 0.9.0 output unless the subscript holds a literal.
                        r.plain = r.plain and ch == "["
                        head = ch == "["
                elif grammar and not expect:
                    return stop(p, prose=True)
                else:
                    expect = False
                    last_lit = False
                    r.first = r.first or "group"
            kind = ch
            lookup = False
            if ch == "(" and _after_identifier(text, v, p):
                j = p
                while j > v and text[j - 1] in _WORD:
                    j -= 1
                name = text[j:p]
                lookup = name in _LOOKUP or name.startswith("get_")
            elif ch == "[" and p > v and (_word(text[p - 1]) or text[p - 1] in ")]\"'`"):
                kind = "sub"
            frames.append(_Frame(_CLOSER[ch], kind, lookup, p + 1))
            pos = p + 1
            continue
        if ch in ")]}":
            if not frames:
                return stop(p)
            if frames[-1].closer != ch:
                return stop(_line_end(text, p, limit), True)
            f = frames.pop()
            if f.kind == "sub" and len(f.lits) == 1 and not f.other:
                f.lits[0].key = True
            if frames:
                frames[-1].other = True
            else:
                last_end = p + 1
                head = False
            pos = p + 1
            continue
        if ch == "," and frames:
            f = frames[-1]
            f.arg = p + 1
            f.first = False
            f.other = True
            pos = p + 1
            continue
        return stop(p, bool(frames) and ch in "\r\n")


def _judge(text: str, lits: list[_Lit], check: Callable[[str], bool], skip: int) -> _Spans:
    out: _Spans = []
    for lit in lits[skip:]:
        if lit.key:
            continue
        lm = _LITERAL.match(text, lit.quote)
        if lm is not None:
            s, e = lm.span("v")
            out.append((s, e, check(text[s:e]), True))
    return out


def _next_quote(text: str, v: int, memo: dict[str, Any]) -> int:
    # The first quote or line end in [v, v + _CAP), or -1; the last search is
    # kept so that keys on a long line without quotes do not scan it again.
    hi = v + _CAP
    start = v
    last = memo.get("quote")
    if last is not None and last[0] <= v:
        found, seen = last[1], last[2]
        if found >= v:
            return found if found < hi else -1
        if found < 0:
            start = max(v, seen)
    found = -1
    if start < hi:
        q = _QUOTE_CH.search(text, start, hi)
        found = -1 if q is None else q.start()
    memo["quote"] = (v, found, max(hi, start))
    return found


def _expression(
    text: str, v: int, check: Callable[[str], bool], memo: dict[str, Any]
) -> tuple[_Spans, bool]:
    # (spans, today): today keeps the 0.9.0 output of the match as well. A
    # value read before is not read again: the same start reuses the result
    # (key: SecretStr = ... has SecretStr as a key too), a key inside it keeps
    # its 0.9.0 output, and past the cap only the new text is read.
    cover = memo.get("cover")
    if cover is not None and cover[0] <= v < cover[1]:
        if v == cover[0]:
            same: tuple[_Spans, bool] = cover[3]
            return same
        if not cover[2] or v + _CAP <= cover[1]:
            return [], True
        r = _read(text, cover[1], v + _CAP, False)
        memo["cover"] = (cover[0], max(r.end, cover[1] + 1), r.capped, cover[3])
        if r.fail and (r.lits or r.capped):
            return [(cover[1], r.end, True, True)], True
        return _judge(text, r.lits, check, 0), True
    n = len(text)
    q = _next_quote(text, v, memo)
    if q >= 0 and text[q] in "\r\n" or q < 0 and v + _CAP >= n:
        end = n if q < 0 else q
        result: tuple[_Spans, bool] = ([], True)
        memo["cover"] = (v, max(end, v + 1), False, result)
        return result
    r = _read(text, v, v + _CAP, True)
    result = _decide(text, v, r, check)
    memo["cover"] = (v, max(r.end, v + 1), r.capped, result)
    return result


def _decide(text: str, v: int, r: _Value, check: Callable[[str], bool]) -> tuple[_Spans, bool]:
    lits = r.lits
    if r.prose:
        return (_judge(text, lits, check, 0) if r.seen else []), True
    if r.fail and (lits or r.capped):
        if lits and r.items == 1 and lits[0].start == v and not _word(text[v]):
            return [], True
        return [(v, r.end, True, True)], False
    if not lits:
        return [], True
    if r.items == 1 and lits[0].start == v and not _word(text[v]):
        return [], True
    if r.first == "tick" and lits[0].start == v:
        return _judge(text, lits, check, 1), True
    return _judge(text, lits, check, 0), r.first == "word" and r.plain


class AssignmentDetector(Detector):
    name = "secrets_assignment"
    token = "SECRETS_ASSIGNMENT"
    region = "secrets"
    feasibility = "high"
    default_enabled = False
    value_group = "secrets_assignment_value"
    key_aware = True

    pattern = re.compile(_pattern(_TIGHT_ANY, _ANY), re.ASCII)

    def validate(self, candidate: str) -> bool:
        if _CODE.fullmatch(candidate):
            return False
        if candidate.startswith("{") and candidate.endswith("}"):
            return False
        return not is_placeholder(candidate)

    def _value_spans(
        self, text: str, m: re.Match[str], check: Callable[[str], bool], memo: dict[str, Any]
    ) -> list[tuple[int, int, bool, bool]]:
        # A key inside the value (key=password: hunter22) is read as well: a value of
        # it that starts inside this one widens it, and one that starts later is added.
        # The search still goes on after this match, as without it. An expression read
        # string by string or to the line end has its keys searched already.
        # Each of the two levels read has a memo of its own, so that the main one only
        # moves forward.
        # So do the key names added after 1.1.0, so that they do not use up the memo of
        # the others. One inside another key's quoted string can still hide a later key.
        added = _ADDED.search(text, m.start(), m.regs[_AT][0]) is not None
        if added:
            memo = memo.setdefault("added", {"level": memo.get("level", 0)})
        spans = self._spans(text, m, check, memo)
        if added:
            # A later string with a key of its own is left to that key.
            spans = [x for x in spans if x[0] < m.end() or not _NESTED.search(text, x[0], x[1])]
        near = [i for i, (s, _, ok, _) in enumerate(spans) if ok and s < m.end()]
        level = memo.setdefault("level", 0)
        if not near or level == 2 or (not added and any(s == e for s, e, _, _ in spans)):
            return spans
        i = max(near, key=lambda i: spans[i][1])
        s, e, _, _ = spans[i]
        k = _nested(text, s, e, added)
        inner = self.pattern.match(text, k) if k >= 0 else None
        if inner is None:
            return spans
        ahead = memo.setdefault("inner", {"level": level + 1})
        found = [(a, b) for a, b, ok, _ in self._value_spans(text, inner, check, ahead) if ok]
        spans[i] = (s, max([e, *(b for a, b in found if a < e)]), True, True)
        return spans + [(a, b, True, True) for a, b in found if a >= e]

    def _spans(
        self, text: str, m: re.Match[str], check: Callable[[str], bool], memo: dict[str, Any]
    ) -> _Spans:
        if m.regs[_TIGHT][0] >= 0 and not _lines(memo, text, m.start()).calls:
            loose = _NO_TIGHT.match(text, m.start())
            if loose is None:
                return []
            m = loose
        v = m.regs[_AT][0]
        spans, today = _expression(text, v, check, memo)
        if _REDACTED.match(text, v):
            spans, today = [], True
        if not today:
            return [*_type_spans(text, m, check, memo), (v, v, False, False), *spans]
        base: re.Match[str] | None = m
        if m.regs[_TYPE][0] < 0 and m.regs[_VALUE][0] < 0:
            base = _LEGACY.match(text, m.start())
        out = [] if base is None else _today(text, base, check, memo)
        for s, e, ok, shown in spans:
            for ts, te, _, _ in out:
                if ts <= s < te:
                    s = te
            if s < e:
                out.append((s, e, ok, shown))
        return out

    def match_key(self, key: str) -> bool:
        return is_secret_key(key)

    def validate_keyed(self, value: str) -> bool:
        return not is_pure_placeholder(value)

    def normalize(self, candidate: str) -> str:
        return candidate


_NO_TIGHT = re.compile(_pattern(_TIGHT_NONE, _ANY), re.ASCII)
_LEGACY = re.compile(_pattern(_TIGHT_NONE, r"(?!)"), re.ASCII)
_GROUPS = AssignmentDetector.pattern.groupindex
_TYPE = _GROUPS["secrets_assignment_type"]
_TIGHT = _GROUPS["secrets_assignment_tight"]
_AT = _GROUPS["secrets_assignment_at"]
_QUOTE = _GROUPS["secrets_assignment_quote"]
_VALUE = _GROUPS["secrets_assignment_value"]


_ADDED = re.compile(r"(?i:passphrase|(?:encryption|signing|account)[_-]?key|contrase)", re.ASCII)
# A value redacted before, then a shell operator: what follows is a command.
_REDACTED = re.compile(
    r"\{\{SECRETS_(?:ASSIGNMENT|CLI_PASSWORD)(?:_[0-9]{1,9})?\}\}"
    r"[ \t]{0,8}(?:&&?|\|&?(?!\|))[ \t]{0,8}[\"'`({\[]"
)
_NESTED = re.compile(
    r"(?<![A-Za-z0-9_.-])" + KEY + QUALIFIER_GUARD + r"\\?[\"']?[ \t]{0,8}[:=]", re.ASCII
)


def _nested(text: str, s: int, e: int, quoted: bool) -> int:
    # The last credential key in the value text[s:e], or -1; in quotes only if asked.
    if (
        not quoted
        and s
        and text[s - 1] in "\"'`"
        and text[e : e + 2].lstrip("\\")[:1] == text[s - 1]
    ):
        return -1
    k = -1
    for m in _NESTED.finditer(text, max(s, e - 320), e + 16):
        if m.start() >= e:
            break
        k = m.start()
    return k


def _lines(memo: dict[str, Any], text: str, key: int) -> _Lines:
    lines = memo.get("lines")
    if lines is None:
        lines = memo["lines"] = _Lines(text)
    assert isinstance(lines, _Lines)
    return lines.at(key)


def _type_spans(
    text: str, m: re.Match[str], check: Callable[[str], bool], memo: dict[str, Any]
) -> list[tuple[int, int, bool, bool]]:
    s, e = m.regs[_TYPE]
    if s < 0:
        return []
    if text[e - 1] in _PARTNER:
        e = _cut(text, s, e, _lines(memo, text, m.start()))
    if s >= e:
        return []
    t = text[s:e]
    ok = not _is_type(t) and check(t)
    return [(s, e, ok, ok)]


def _today(
    text: str, m: re.Match[str], check: Callable[[str], bool], memo: dict[str, Any]
) -> list[tuple[int, int, bool, bool]]:
    out = _type_spans(text, m, check, memo)
    regs = m.regs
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


register(AssignmentDetector())
