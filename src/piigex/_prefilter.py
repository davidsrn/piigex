"""Derive cheap entry conditions from detector patterns to speed up the scan.

The engine needs every position where some detector pattern matches. A plain
alternation of all patterns makes the regex engine try every branch at every
character, because most branches open with a lookbehind and the engine cannot
skip ahead on them. This module reads each pattern's parse tree and derives two
necessary conditions for a match at position p:

- the set of characters text[p] can be (``first``), and
- the set of characters text[p - 1] can be, from a leading lookbehind (``prev``).

Characters are tracked exactly for ASCII as a 128-bit mask plus one flag for
"any non-ASCII character". Every derivation over-approximates: when a construct
is not understood the result widens, and a pattern whose start cannot be derived
at all gets ``None`` so the engine treats it as able to start anywhere.
"""

from __future__ import annotations

import re
import sys
from functools import lru_cache
from typing import Any, NamedTuple

if sys.version_info >= (3, 11):
    from re import _parser
else:  # pragma: no cover
    import sre_parse as _parser

ALL = (1 << 128) - 1
_LETTERS = sum(1 << c for c in range(128) if chr(c).isalpha())
_TOP = (ALL, True, True)
_CHAR_OPS = frozenset({"LITERAL", "NOT_LITERAL", "IN", "ANY"})
_REPEAT_OPS = frozenset({"MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"})
_ZERO_WIDTH_OPS = frozenset({"AT", "ASSERT", "ASSERT_NOT"})
_GROUP_REFERENCE_OPS = frozenset({"GROUPREF", "GROUPREF_EXISTS", "GROUPREF_IGNORE"})
_GROUP_REFERENCE_OPS |= {"GROUPREF_LOC_IGNORE", "GROUPREF_UNI_IGNORE"}
_TYPE_FLAGS = re.ASCII | re.LOCALE | re.UNICODE
# Any inline type flag, scoped or global.
_TYPE_FLAG = re.compile(r"\(\?[aiLmsux]*[aLu]")
# Global inline flags at the very start of a pattern.
_LEADING_FLAGS = re.compile(r"(?:\(\?[aiLmsux]+\))+")
# A global inline flag such as (?i) or (?a); a scoped one has a colon or a dash.
# The parentheses must not be escaped. A match inside a character class is a
# false alarm, which only costs speed.
_GLOBAL_FLAG = re.compile(r"(?<!\\)(?:\\\\)*\(\?[aiLmsux]+\)")
_CATEGORY_SOURCE = {
    "CATEGORY_DIGIT": (r"\d", False),
    "CATEGORY_NOT_DIGIT": (r"\D", True),
    "CATEGORY_SPACE": (r"\s", False),
    "CATEGORY_NOT_SPACE": (r"\S", True),
    "CATEGORY_WORD": (r"\w", False),
    "CATEGORY_NOT_WORD": (r"\W", True),
}


class _Unknown(Exception):
    pass


class Shape(NamedTuple):
    first: int
    first_na: bool
    prev: int
    prev_na: bool
    prev_start: bool


@lru_cache(maxsize=1024)
def _parse(source: str, flags: int) -> Any:
    # Parse trees are only read, so one per pattern serves every analysis.
    return _parser.parse(source, flags)


def _name(op: Any) -> str:
    return str(getattr(op, "name", op))


def _data(sub: Any) -> list[Any]:
    return list(sub.data)


def _scoped(flags: int, add: int, delete: int) -> int:
    # Flags inside a scoped group (?a:...), (?u:...), (?i:...). As in sre, a
    # scoped type flag replaces the outer one instead of joining it.
    if add & _TYPE_FLAGS:
        flags &= ~_TYPE_FLAGS
    return (flags | add) & ~delete


def _bit(c: int) -> int:
    return 1 << c if c < 128 else 0


@lru_cache(maxsize=64)
def _category(name: str, ascii_only: bool) -> tuple[int, bool]:
    if name not in _CATEGORY_SOURCE:
        raise _Unknown(name)
    src, negated = _CATEGORY_SOURCE[name]
    rx = re.compile(src, re.ASCII if ascii_only else 0)
    mask = sum(1 << c for c in range(128) if rx.match(chr(c)))
    return mask, negated or not ascii_only


def _swapcase(mask: int) -> int:
    out = mask
    for c in range(128):
        if mask >> c & 1 and _LETTERS >> c & 1:
            out |= _bit(ord(chr(c).swapcase()))
    return out


def _charset(op: str, av: Any, flags: int) -> tuple[int, bool]:
    # Exact for ASCII unless IGNORECASE is in effect, where it widens.
    icase = bool(flags & re.IGNORECASE)
    ascii_only = bool(flags & re.ASCII)
    if op == "LITERAL":
        if av >= 128:
            return (_LETTERS, True) if icase else (0, True)
        return (_swapcase(_bit(av)), True) if icase else (_bit(av), False)
    if op == "NOT_LITERAL":
        if icase or av >= 128:
            return ALL, True
        return ALL & ~_bit(av), True
    if op == "ANY":
        return (ALL, True) if flags & re.DOTALL else (ALL & ~_bit(10), True)
    if op != "IN":
        raise _Unknown(op)
    mask = 0
    na = False
    negate = False
    for iop, iav in av:
        n = _name(iop)
        if n == "NEGATE":
            negate = True
        elif n == "LITERAL":
            mask |= _bit(iav)
            na = na or iav >= 128
        elif n == "RANGE":
            lo, hi = iav
            for c in range(lo, min(hi, 127) + 1):
                mask |= 1 << c
            na = na or hi >= 128
        elif n == "CATEGORY":
            m, cna = _category(_name(iav), ascii_only)
            mask |= m
            na = na or cna
        else:
            raise _Unknown(n)
    if negate:
        if icase:
            return ALL, True
        return ALL & ~mask, True
    if icase:
        mask = _swapcase(mask) | (_LETTERS if na else 0)
        na = True
    return mask, na


def _seq_first(items: list[Any], flags: int) -> tuple[int, bool, bool]:
    mask = 0
    na = False
    for op, av in items:
        m, n, nullable = _item_first(_name(op), av, flags)
        mask |= m
        na = na or n
        if not nullable:
            return mask, na, False
    return mask, na, True


def _item_first(op: str, av: Any, flags: int) -> tuple[int, bool, bool]:
    if op in _CHAR_OPS:
        m, n = _charset(op, av, flags)
        return m, n, False
    if op in _REPEAT_OPS:
        lo, hi, sub = av
        if hi == 0:
            return 0, False, True
        m, n, nullable = _seq_first(_data(sub), flags)
        return m, n, nullable or lo == 0
    if op == "SUBPATTERN":
        _group, add, delete, sub = av
        return _seq_first(_data(sub), _scoped(flags, add, delete))
    if op == "ATOMIC_GROUP":
        return _seq_first(_data(av), flags)
    if op == "BRANCH":
        mask = 0
        na = False
        nullable = False
        for alt in av[1]:
            m, n, z = _seq_first(_data(alt), flags)
            mask |= m
            na = na or n
            nullable = nullable or z
        return mask, na, nullable
    if op in _ZERO_WIDTH_OPS:
        return 0, False, True
    raise _Unknown(op)


def _and(a: tuple[int, bool, bool], b: tuple[int, bool, bool]) -> tuple[int, bool, bool]:
    return a[0] & b[0], a[1] and b[1], a[2] and b[2]


def _or(a: tuple[int, bool, bool], b: tuple[int, bool, bool]) -> tuple[int, bool, bool]:
    return a[0] | b[0], a[1] or b[1], a[2] or b[2]


def _lookbehind(positive: bool, sub: Any, flags: int) -> tuple[int, bool, bool]:
    items = _data(sub)
    if not items:
        return _TOP
    op, av = items[-1]
    op = _name(op)
    if op not in _CHAR_OPS:
        return _TOP
    if positive:
        # text[p - 1] must be in the set of the lookbehind's last character.
        m, n = _charset(op, av, flags)
        return m, n, False
    if len(items) != 1 or flags & re.IGNORECASE:
        return _TOP
    # A one-character negative lookbehind: text[p - 1] must lie outside the set.
    # The set is exact for ASCII here, so its complement is safe.
    m, _n = _charset(op, av, flags)
    return ALL & ~m, True, True


def _seq_prev(items: list[Any], flags: int) -> tuple[int, bool, bool]:
    cond = _TOP
    for op, av in items:
        name = _name(op)
        if name in ("ASSERT", "ASSERT_NOT"):
            direction, sub = av
            if direction < 0:
                cond = _and(cond, _lookbehind(name == "ASSERT", sub, flags))
        elif name == "AT":
            continue
        elif name == "SUBPATTERN":
            _group, add, delete, sub = av
            return _and(cond, _seq_prev(_data(sub), _scoped(flags, add, delete)))
        elif name == "BRANCH":
            alts = [_seq_prev(_data(alt), flags) for alt in av[1]]
            union = alts[0] if alts else _TOP
            for a in alts[1:]:
                union = _or(union, a)
            return _and(cond, union)
        else:
            break
    return cond


def _refers_to_groups(items: Any) -> bool:
    for op, av in items:
        name = _name(op)
        if name in _GROUP_REFERENCE_OPS:
            return True
        for sub in av if isinstance(av, (list, tuple)) else (av,):
            if isinstance(sub, _parser.SubPattern) and _refers_to_groups(_data(sub)):
                return True
            if isinstance(sub, (list, tuple)):
                for alt in sub:
                    if isinstance(alt, _parser.SubPattern) and _refers_to_groups(_data(alt)):
                        return True
    return False


def searchable(source: str) -> str:
    """``source``, made safe for ``search()`` when it holds an inline type flag.

    CPython builds the character set that ``search()`` uses to skip ahead from
    the pattern's opening class with the outer flags, ignoring a scoped type
    flag: ``re.compile(r"(?u:\\w)\\d", re.ASCII).search("\\u00e91")`` finds
    nothing although ``match()`` succeeds. An empty lookahead in front, after
    any global flags, turns that skip off.
    """
    if not _TYPE_FLAG.search(source):
        return source
    lead = _LEADING_FLAGS.match(source)
    k = lead.end() if lead else 0
    return f"{source[:k]}(?=){source[k:]}"


@lru_cache(maxsize=1024)
def stands_alone(source: str, flags: int) -> bool:
    """Whether ``source`` must be compiled on its own, never joined with others.

    A group reference (a backreference or a conditional) points at a group by
    number, which changes when the pattern sits after other patterns, and a
    global inline flag would apply to every joined pattern.
    """
    if _GLOBAL_FLAG.search(source):
        return True
    try:
        return _refers_to_groups(_data(_parse(source, flags)))
    except Exception:
        return True


@lru_cache(maxsize=1024)
def shape(source: str, flags: int) -> Shape | None:
    """Necessary conditions for a match of ``source`` compiled with ``flags``.

    Returns None when they cannot be derived, including for patterns that can
    match the empty string.
    """
    try:
        parsed = _parse(source, flags)
        f = int(parsed.state.flags)
        items = _data(parsed)
        first, first_na, nullable = _seq_first(items, f)
        if nullable:
            return None
        prev, prev_na, prev_start = _seq_prev(items, f)
    except Exception:
        return None
    return Shape(first, first_na, prev, prev_na, prev_start)


def _fixed_paths(items: list[Any], flags: int) -> list[list[tuple[int, int, bool]]]:
    # For each way the pattern can begin (one per alternative of a leading
    # BRANCH), the character sets found at fixed offsets from the match start.
    out: list[tuple[int, int, bool]] = []
    offset = 0
    for op, av in items:
        name = _name(op)
        if name in _CHAR_OPS:
            out.append((offset, *_charset(name, av, flags)))
            offset += 1
        elif name in _ZERO_WIDTH_OPS:
            continue
        elif name in _REPEAT_OPS:
            lo, hi, sub = av
            sub_items = _data(sub)
            if len(sub_items) != 1 or _name(sub_items[0][0]) not in _CHAR_OPS:
                break
            mask, na = _charset(_name(sub_items[0][0]), sub_items[0][1], flags)
            out.extend((offset + j, mask, na) for j in range(min(lo, 64)))
            if lo != hi:
                break
            offset += lo
        elif name in ("SUBPATTERN", "BRANCH") and offset == 0:
            if name == "SUBPATTERN":
                _group, add, delete, sub = av
                return _fixed_paths(_data(sub), _scoped(flags, add, delete))
            paths: list[list[tuple[int, int, bool]]] = []
            for alt in av[1]:
                paths.extend(_fixed_paths(_data(alt), flags))
            return paths
        else:
            break
    return [out]


# Rough share of each character in prose, chat and code (per ~120 characters),
# with English letter frequencies for the lower-case letters. Only used to
# pick the cheapest way to scan for a detector; it never affects which
# positions are found.
_LETTERS_BY_FREQUENCY = "etaoinshrdlcumwfgypbvkjxqz"
_LETTER_PERCENTS = (
    *(12.7, 9.1, 8.2, 7.5, 7.0, 6.7, 6.3, 6.1, 6.0, 4.3, 4.0, 2.8, 2.8),
    *(2.4, 2.4, 2.2, 2.0, 2.0, 1.9, 1.5, 1.0, 0.8, 0.15, 0.15, 0.1, 0.07),
)
_LETTER_PERCENT = dict(zip(_LETTERS_BY_FREQUENCY, _LETTER_PERCENTS, strict=True))


def _char_weight(c: int) -> float:
    ch = chr(c)
    if ch == " ":
        return 15.0
    if ch in _LETTER_PERCENT:
        return _LETTER_PERCENT[ch] * 0.78
    if ch in ".,\n":
        return 1.0
    if ch.isupper():
        return 0.4
    if ch.isdigit():
        return 0.5
    if ch.isprintable() or ch == "\t":
        return 0.2
    return 0.01


_WEIGHTS = tuple(_char_weight(c) for c in range(128))


def weight(mask: int, na: bool) -> float:
    return sum(w for c, w in enumerate(_WEIGHTS) if mask >> c & 1) + (1.0 if na else 0.0)


@lru_cache(maxsize=1024)
def anchors(source: str, flags: int) -> tuple[tuple[int, int, bool], ...] | None:
    """One (offset, mask, non-ASCII) per alternative of the pattern's start.

    Each is the rarest fixed-offset character set at offset 1 or more. None when
    some alternative has no such set.
    """
    try:
        parsed = _parse(source, flags)
        paths = _fixed_paths(_data(parsed), int(parsed.state.flags))
    except Exception:
        return None
    out: list[tuple[int, int, bool]] = []
    for path in paths:
        cands = [(weight(m, n), o, m, n) for o, m, n in path if o >= 1 and (m or n)]
        if not cands:
            return None
        _w, o, m, n = min(cands, key=lambda c: (c[0], c[1]))
        out.append((o, m, n))
    return tuple(out) if out else None


def _ranges(mask: int) -> str:
    parts: list[str] = []
    c = 0
    while c < 128:
        if mask >> c & 1:
            lo = c
            while c + 1 < 128 and mask >> (c + 1) & 1:
                c += 1
            parts.append(f"\\x{lo:02x}" if lo == c else f"\\x{lo:02x}-\\x{c:02x}")
        c += 1
    return "".join(parts)


def char_class(mask: int, na: bool) -> str:
    """A regex character class for the ASCII mask plus, optionally, non-ASCII."""
    if na:
        # Negated, because a range up to U+10FFFF makes re.compile build a
        # 64K-entry table in Python for every class.
        rest = ALL & ~mask
        return f"[^{_ranges(rest)}]" if rest else "[\\s\\S]"
    return f"[{_ranges(mask)}]" if mask else "(?!)"


_SIGNATURE = 8


@lru_cache(maxsize=1024)
def signature(source: str, flags: int) -> tuple[tuple[int, bool], ...]:
    """The character sets every match has at offsets 0, 1, ... (up to 8)."""
    try:
        parsed = _parse(source, flags)
        paths = _fixed_paths(_data(parsed), int(parsed.state.flags))
    except Exception:
        return ()
    if not paths or not all(paths):
        # Fall back to the first character, which shape() can still derive.
        sh = shape(source, flags)
        return () if sh is None else ((sh.first, sh.first_na),)
    by_offset = [{o: (m, n) for o, m, n in path} for path in paths]
    out: list[tuple[int, bool]] = []
    for k in range(_SIGNATURE):
        if not all(k in sets for sets in by_offset):
            break
        mask = 0
        na = False
        for sets in by_offset:
            m, n = sets[k]
            mask |= m
            na = na or n
        out.append((mask, na))
    return tuple(out)


def _back(k: int) -> str:
    return "[\\s\\S]" if k == 0 else f"[\\s\\S]{{{k + 1}}}"


class _Trie:
    __slots__ = ("ends", "children")

    def __init__(self) -> None:
        self.ends: list[str] = []
        self.children: dict[tuple[int, bool], _Trie] = {}


def _emit(node: _Trie, back: int) -> str:
    parts: list[str] = []
    if node.ends:
        body = "|".join(f"(?:{src})" for src in node.ends)
        if back == 0:
            parts.append(f"(?=(?:{body}))")
        else:
            parts.append(f"(?<=(?=(?:{body}))[\\s\\S]{{{back}}})")
    for (m, n), child in node.children.items():
        parts.append(char_class(m, n) + _emit(child, back + 1))
    return parts[0] if len(parts) == 1 else "(?:" + "|".join(parts) + ")"


def _subgroups(sources: list[str], flags: int, skip_first: bool) -> str:
    # The sources' full patterns, for the trigger position p. The sources'
    # signatures form a trie that the regex consumes character by character, so
    # sources sharing leading sets share those checks, and a branch fails with
    # plain set lookups before any full pattern runs. A source's patterns run in
    # a lookahead anchored back at p once its whole signature has matched. With
    # skip_first the caller has already consumed text[p].
    start = 1 if skip_first else 0
    root = _Trie()
    for src in sources:
        node = root
        for key in signature(src, flags)[start:]:
            node = node.children.setdefault(key, _Trie())
        node.ends.append(src)
    return _emit(root, start)


class LaneSpec(NamedTuple):
    """Trigger positions are the match starts of ``source`` minus ``offset``.

    Offset -1 lanes consume the character before the trigger. They cannot
    report position 0, so ``at_start`` matches there instead (empty if none).
    """

    offset: int
    source: str
    at_start: str


def _either(alts: list[tuple[int, bool, str]]) -> str:
    # Alternatives that each consume exactly one character. The leading class
    # lets the regex engine skip characters that open none of them.
    if len(alts) == 1:
        return alts[0][2]
    union = 0
    union_na = False
    for m, n, _src in alts:
        union |= m
        union_na = union_na or n
    inner = "|".join(src for _m, _n, src in alts)
    return f"{char_class(union, union_na)}(?<={inner})"


_DIGITS = sum(1 << c for c in range(48, 58))
_UPPER = sum(1 << c for c in range(65, 91))
_LOWER = sum(1 << c for c in range(97, 123))
CATEGORIES = (
    (_DIGITS, False),
    (_UPPER, False),
    (_LOWER, False),
    (ALL & ~(_DIGITS | _UPPER | _LOWER), False),
    (0, True),
)


def _first_lane(groups: dict[Shape, list[str]], flags: int) -> str:
    # Detectors entered at their first character, as a tree of cheap checks.
    # Level one is the category of that character (digit, upper, lower, other
    # ASCII, non-ASCII), so a character only meets detectors that can start
    # with it. When every detector in a category rejects a previous character
    # of the same category, that check is shared, so the middle of a digit or
    # letter run fails once. Level two is the signature subgroups.
    alts: list[str] = []
    union = 0
    union_na = False
    for cat, cat_na in CATEGORIES:
        blocks: dict[bool, tuple[int, bool, list[str]]] = {}
        for sh, members in groups.items():
            m0 = sh.first & cat
            n0 = sh.first_na and cat_na
            if not m0 and not n0:
                continue
            bans_cat = sh.prev_start and not (sh.prev & cat) and not (cat_na and sh.prev_na)
            m, n, srcs = blocks.get(bans_cat, (0, False, []))
            blocks[bans_cat] = (m | m0, n or n0, srcs + members)
        for bans_cat, (m, n, srcs) in sorted(blocks.items(), reverse=True):
            guard = f"(?<!{char_class(cat, cat_na)}[\\s\\S])" if bans_cat else ""
            alts.append(f"{char_class(m, n)}{guard}(?:{_subgroups(srcs, flags, True)})")
            union |= m
            union_na = union_na or n
    return f"{char_class(union, union_na)}(?<=(?=(?:{'|'.join(alts)})){_back(0)})"


# Cost model for picking how each detector is entered, in units of the
# character weights above: entering a lane at a character costs its weight,
# and every extra lane adds a pass over the whole text (cheap when the lane
# scans for one literal character).
_CLASS_LANE = 24.0
_LITERAL_LANE = 3.6


def _is_literal(mask: int, na: bool) -> bool:
    return not na and mask != 0 and mask & (mask - 1) == 0


def plan_lanes(sources: list[str], flags: int) -> list[LaneSpec]:
    """Regexes that together match at exactly the positions where a source matches.

    Each source is entered through the cheapest necessary condition the parse
    tree offers: its first character (offset 0), the character before it
    (offset -1), or a rare character at a fixed offset in every alternative
    (offset k). Every lane regex starts with a consuming character class, so
    the regex engine skips the characters that open no entry; the full
    patterns only run, in a lookahead, after the cheap checks pass. Sources
    whose start cannot be derived go to a plain alternation.
    """
    first_groups: dict[Shape, list[str]] = {}
    prev_groups: dict[tuple[int, bool], list[str]] = {}
    prev_start: list[str] = []
    anchor_groups: dict[tuple[int, int, bool], list[str]] = {}
    plain: list[str] = []
    for src in sources:
        sh = shape(src, flags)
        if sh is None:
            plain.append(src)
            continue
        best = weight(sh.first, sh.first_na)
        choice = "first"
        if (sh.prev, sh.prev_na, sh.prev_start) != _TOP:
            w = weight(sh.prev, sh.prev_na) + (0.0 if prev_groups else _CLASS_LANE)
            if w < best:
                best, choice = w, "prev"
        anc = anchors(src, flags)
        if anc is not None:
            w = 0.0
            for key in dict.fromkeys(anc):
                w += weight(key[1], key[2])
                if key not in anchor_groups:
                    w += _LITERAL_LANE if _is_literal(key[1], key[2]) else _CLASS_LANE
            if w < best:
                best, choice = w, "anchor"
        if choice == "first":
            first_groups.setdefault(sh, []).append(src)
        elif choice == "prev":
            prev_groups.setdefault((sh.prev, sh.prev_na), []).append(src)
            if sh.prev_start:
                prev_start.append(src)
        else:
            for key in dict.fromkeys(anc or ()):
                anchor_groups.setdefault(key, []).append(src)

    lanes: list[LaneSpec] = []
    if first_groups:
        lanes.append(LaneSpec(0, _first_lane(first_groups, flags), ""))
    if prev_groups:
        alts = [
            (pm, pn, f"{char_class(pm, pn)}(?=(?:{_subgroups(srcs, flags, False)}))")
            for (pm, pn), srcs in prev_groups.items()
        ]
        at_start = "|".join(f"(?:{src})" for src in prev_start)
        lanes.append(LaneSpec(-1, _either(alts), at_start))
    for (o, m, n), members in sorted(anchor_groups.items()):
        body = _subgroups(members, flags, False)
        lanes.append(LaneSpec(o, f"{char_class(m, n)}(?<=(?=(?:{body})){_back(o)})", ""))
    if plain:
        lanes.append(LaneSpec(0, searchable("|".join(f"(?:{src})" for src in plain)), ""))
    return lanes
