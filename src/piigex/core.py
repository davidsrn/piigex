from __future__ import annotations

import dataclasses
import re
import threading
from bisect import bisect_left, bisect_right
from collections.abc import Callable
from functools import lru_cache, partial
from typing import Any, NamedTuple

from piigex._fold import _GONE, FOLDABLE, View, fold_text
from piigex._prefilter import CATEGORIES, plan_lanes, searchable, shape, stands_alone
from piigex._valuemap import _trie_regex
from piigex.detectors import (
    as_list,
    check_active,
    check_selection,
    get_detectors,
    get_registry,
)
from piigex.detectors.base import EOL, VALUE_CAP, Detector
from piigex.strategies import _EXACT, Hash, Mask, _canonical, _digest_form
from piigex.tokens import TokenMap
from piigex.types import Match

_SAFE_FLAGS = re.ASCII
_NO_FIXED: frozenset[tuple[int, int]] = frozenset()
# Context keywords count only within this many characters before a match, on
# the same line, and may be at most _MAX_KEYWORD characters long.
_WINDOW = 48
_MAX_KEYWORD = 40
_NO_HIT = 1 << 30
_LINE_BREAK = re.compile(r"[ \t]{0,8}(?:\r\n|\r|\n)[ \t]{0,8}")
# What comes before a digit group inside a match. Not a dot: a digit after "<digit>."
# starts nothing.
_GROUP_SEPS = " -\t\r\n"
_LETTER_OR_DIGIT = re.compile(r"[^\W_]")


Strategy = str | Mask | Hash | Callable[[Match], str]

_TOKEN = "token"
_MASK = "mask"
_HASH = "hash"
_CALL = "callable"


def _strategy(strategy: object) -> tuple[str, Mask | Hash | Callable[[Match], str] | None]:
    if isinstance(strategy, Mask):
        return _MASK, strategy
    if isinstance(strategy, Hash):
        return _HASH, strategy
    if isinstance(strategy, str):
        if strategy == "token":
            return _TOKEN, None
        if strategy == "mask":
            return _MASK, Mask()
        if strategy == "hash":
            raise ValueError('strategy="hash" needs a key: use strategy=Hash(key=...)')
        raise ValueError(
            f"unknown strategy {strategy!r}: use 'token', 'mask', Mask(...), Hash(...) "
            "or a callable"
        )
    if isinstance(strategy, type) and issubclass(strategy, (Mask, Hash)):
        raise TypeError(
            f"strategy={strategy.__name__} is the class; pass an instance such as "
            f"{strategy.__name__}(...)"
        )
    if callable(strategy):
        return _CALL, strategy
    raise TypeError(
        "strategy must be 'token', 'mask', a Mask or Hash instance, or a callable, "
        f"not {type(strategy).__name__}"
    )


def _format_key(k: object) -> str:
    sk = str(k)
    if any(c in sk for c in ".[]"):
        return f'["{sk}"]'
    return sk


def _checked(check: Callable[[str], bool], value: str) -> bool:
    # A validator that raises (stdnum modules have done so on odd input) counts
    # as valid, so the value is redacted: a crashed check must never leave PII
    # in the output, and one detector can never crash a scan. KeyboardInterrupt
    # and SystemExit are not Exceptions and still propagate.
    try:
        return check(value)
    except Exception:
        return True


def _checked_keywords(det: Detector) -> tuple[str, ...]:
    keywords = det.context
    if not isinstance(keywords, tuple):
        raise ValueError(f"Detector {det.name!r} context must be a tuple of keywords")
    for kw in keywords:
        # " ".join(kw.split()) == kw rules out an empty keyword, leading or
        # trailing whitespace, repeated spaces and any whitespace but a space.
        if (
            not isinstance(kw, str)
            or " ".join(kw.split()) != kw
            or not kw
            or kw != kw.lower()
            or len(kw) > _MAX_KEYWORD
        ):
            raise ValueError(
                f"Detector {det.name!r} context keyword {kw!r} must be a non-empty "
                f"lowercase string of at most {_MAX_KEYWORD} characters, with words "
                "separated by single spaces"
            )
    return keywords


@lru_cache(maxsize=256)
def _keyword_pattern(keywords: tuple[str, ...]) -> re.Pattern[str]:
    # Longest keyword first, so "nhs number" wins over "nhs" at the same place.
    # A space matches any run of spaces, "-", "_" or ".". No letter or digit
    # may come before a keyword and no letter after it; a digit may follow.
    alternatives = sorted(set(keywords), key=lambda k: (-len(k), k))
    body = "|".join(r"[ \-_.]+".join(map(re.escape, k.split())) for k in alternatives)
    return re.compile(rf"(?<![^\W_])(?:{body})(?![^\W\d_])", re.IGNORECASE)


def _nearest(pat: re.Pattern[str], text: str, lo: int, stop: int, start: int) -> int | None:
    # Distance from the end of the last keyword hit that ends by start, or None.
    # Searching the whole text between lo and stop lets the bounds see the
    # real neighbouring characters.
    dist = None
    pos = lo
    while True:
        m = pat.search(text, pos, stop)
        if m is None:
            return dist
        e = m.end()
        if e <= start:
            dist = start - e
        pos = e


def _keyword_before(pat: re.Pattern[str], text: str, start: int, hint: str | None) -> bool:
    # A keyword in the JSON key, or one that ends by start within the window
    # before it on the same line.
    if hint is not None and pat.search(hint) is not None:
        return True
    lo = start - _WINDOW if start > _WINDOW else 0
    cut = max(text.rfind("\n", lo, start), text.rfind("\r", lo, start))
    if cut >= lo:
        lo = cut + 1
    if lo >= start:
        return False
    stop = start + 1 if start < len(text) else start
    return _nearest(pat, text, lo, stop, start) is not None


def _gates(dets: list[Detector]) -> dict[str, tuple[re.Pattern[str], re.Pattern[str]]]:
    # needs_context: the gate pattern and the keyword pattern of each detector.
    out: dict[str, tuple[re.Pattern[str], re.Pattern[str]]] = {}
    for d in dets:
        gate = d.needs_context
        if gate is None:
            continue
        if d.value_group is not None:
            raise ValueError(f"Detector {d.name!r} needs_context does not apply to a value_group")
        if not isinstance(gate, re.Pattern) or not isinstance(gate.pattern, str):
            raise ValueError(f"Detector {d.name!r} needs_context must be a compiled str pattern")
        if gate.flags != re.ASCII:
            raise ValueError(
                f"Detector {d.name!r} needs_context must use re.ASCII and no other flag"
            )
        keywords = _checked_keywords(d)
        if not keywords:
            raise ValueError(f"Detector {d.name!r} needs_context needs context keywords")
        out[d.name] = (gate, _keyword_pattern(keywords))
    return out


def _checked_spans(
    det: Detector,
    text: str,
    m: re.Match[str],
    check: Callable[[str], bool],
    memo: dict[str, Any],
) -> list[tuple[int, int, bool, bool]]:
    # A value_spans hook that raises falls back to one redacted span over every
    # named group that took part and is not empty (in key: T = value, T and the
    # value), so a crash never leaves a value in clear. When only empty groups
    # took part, the span runs from the first of them to the line end, at most
    # VALUE_CAP characters.
    try:
        return det._value_spans(text, m, check, memo)
    except Exception:
        took = [m.span(g) for g in m.re.groupindex if m.start(g) >= 0]
        spans = [(s, e) for s, e in took if e > s]
        if spans:
            return [(min(s for s, _ in spans), max(e for _, e in spans), True, True)]
        if not took:
            return []
        start = min(s for s, _ in took)
        eol = EOL.search(text, start, start + VALUE_CAP)
        end = eol.start() if eol else min(start + VALUE_CAP, len(text))
        return [(start, end, True, True)] if end > start else []


def _at(value: str) -> str:
    # An email written with %40 for @ (see EmailDetector.validate).
    return value if "@" in value else value.replace("%40", "@", 1)


def _overlaps(a: Match, b: Match) -> bool:
    return a.start < b.end and b.start < a.end


def _part(m: Match, text: str, start: int, end: int) -> Match | None:
    # The part of m in text[start:end], from its first letter or digit; None without one.
    first = _LETTER_OR_DIGIT.search(text, start, end)
    if first is None:
        return None
    if end < m.end:
        while not text[end - 1].isalnum():
            end -= 1
    return Match(m.name, m.token, first.start(), end, text[first.start() : end], m.valid)


def _merge_invalid(valid: list[Match], invalid: list[Match]) -> list[Match]:
    # Both lists are sorted by start and valid matches never overlap each other.
    # Keep an invalid match only where it overlaps no valid match and no
    # earlier kept invalid match, so scan() output stays non-overlapping.
    merged: list[Match] = []
    i = 0
    last_end = -1
    for m in invalid:
        while i < len(valid) and valid[i].end <= m.start:
            merged.append(valid[i])
            last_end = max(last_end, valid[i].end)
            i += 1
        if m.start < last_end:
            continue
        if i < len(valid) and valid[i].start < m.end:
            continue
        merged.append(m)
        last_end = m.end
    merged.extend(valid[i:])
    return merged


class Scrubber:
    """Find PII with a chosen set of detectors and replace it.

    With no arguments it uses the default-on detectors; ``detectors=`` names an exact
    set, opt-in ones included. ``strategy=`` picks what replaces a match.
    """

    def __init__(
        self,
        detectors: list[str] | None = None,
        *,
        exclude: list[str] | None = None,
        regions: list[str] | None = None,
        min_feasibility: str = "medium",
        validate: bool = True,
        stable_tokens: bool = False,
        token_format: str = "{{{name}}}",
        token_map: TokenMap | None = None,
        prefer: list[str] | None = None,
        strategy: Strategy = "token",
    ) -> None:
        # Each option is read once (it may be a generator) and checked before use.
        detectors = as_list(detectors, "detectors")
        exclude = as_list(exclude, "exclude")
        regions = as_list(regions, "regions")
        prefer = as_list(prefer, "prefer")
        check_selection(
            detectors=detectors, regions=regions, exclude=exclude, prefer=prefer, covered=()
        )
        kind, impl = _strategy(strategy)
        self._kind = kind
        self._mask: Mask | None = impl if isinstance(impl, Mask) else None
        self._hash: Hash | None = impl if isinstance(impl, Hash) else None
        self._fn: Callable[[Match], str] | None = None if isinstance(impl, (Mask, Hash)) else impl
        if token_map is not None:
            _check_token_map(kind, stable_tokens, token_format)
        self._validate = validate
        self._stable_tokens = stable_tokens
        self._token_format = token_format
        self._persistent_token_map = token_map
        self._literals: _Literals | None = None

        self._detectors: list[Detector] = get_detectors(
            names=detectors,
            regions=regions,
            min_feasibility=min_feasibility,
            exclude=exclude,
        )
        check_active(self._detectors, detectors=detectors, regions=regions)
        self._det_by_name: dict[str, Detector] = {d.name: d for d in self._detectors}
        # A mask hides these as a fixed run: a secret's tail or length, or a
        # fragment of a longer value, must not show.
        self._digest_forms: dict[str, str] = {d.name: _digest_form(d) for d in self._detectors}
        self._fixed_mask: frozenset[str] = frozenset(
            d.name
            for d in self._detectors
            if d.region == "secrets" or d.value_group is not None or d.key_aware
        )
        self._prefer_rank: dict[str, int] = {}
        if prefer:
            prefer = [entry.lower() for entry in prefer]
            for d in self._detectors:
                ranks = [i for i, entry in enumerate(prefer) if entry in (d.name, d.region)]
                self._prefer_rank[d.name] = ranks[0] if ranks else len(prefer)

        # Detectors with a value_group report part of their match, so they run in
        # a second pass over the whole text instead of the combined main scan.
        self._main: list[Detector] = [d for d in self._detectors if d.value_group is None]
        self._grouped: list[Detector] = [d for d in self._detectors if d.value_group]
        self._keyed: Detector | None = next((d for d in self._detectors if d.key_aware), None)
        for d in self._detectors:
            g = d.value_group
            if g is not None and g not in d.pattern.groupindex:
                raise ValueError(
                    f"Detector {d.name!r} value_group {g!r} is not a named group in its pattern"
                )
            extra = d.pattern.flags & ~(re.UNICODE | _SAFE_FLAGS)
            if extra:
                # int() forces a stable numeric format across Python versions;
                # IntFlag.__format__ changed between 3.10 and 3.13.
                raise ValueError(
                    f"Detector {d.name!r} uses regex flags "
                    f"({int(extra):#x}) not allowed in the combined engine"
                )

        self._may_cut = frozenset(d.name for d in self._main if d._may_cut)
        self._lanes: tuple[_Lane, ...] = _lanes(
            tuple((d.pattern.pattern, int(d.pattern.flags)) for d in self._main)
        )
        # For each ASCII character, and one entry for any non-ASCII one, the
        # detectors that may start a match there, in registry order: those whose
        # first character can fall in the same category (digit, upper, lower,
        # other ASCII, non-ASCII). Derived from each detector's own pattern and
        # flags; a detector whose start cannot be derived is in every entry.
        shapes = [shape(d.pattern.pattern, int(d.pattern.flags)) for d in self._main]
        per_category = [
            _bucket(
                tuple(
                    d
                    for d, sh in zip(self._main, shapes, strict=True)
                    if sh is None or sh.first & cat or (sh.first_na and cat_na)
                )
            )
            for cat, cat_na in CATEGORIES
        ]
        table = [
            next(b for b, (cat, _na) in zip(per_category, CATEGORIES, strict=True) if cat >> c & 1)
            for c in range(128)
        ]
        table.append(per_category[-1])
        self._dispatch: tuple[_Bucket, ...] = tuple(table)
        self._everyone: _Bucket = _bucket(tuple(self._main))

        # Context keywords pick the label among candidates tied on the span.
        # They are read from the detectors' current ClassVars here, never from
        # the cached buckets, so a changed context shows in the next Scrubber.
        self._index: dict[str, int] = {d.name: i for i, d in enumerate(self._main)}
        self._context: dict[str, re.Pattern[str]] = {}
        every_keyword: set[str] = set()
        for d in self._main:
            keywords = _checked_keywords(d)
            if keywords:
                self._context[d.name] = _keyword_pattern(keywords)
                every_keyword.update(keywords)
        self._any_keyword: re.Pattern[str] | None = (
            _keyword_pattern(tuple(sorted(every_keyword))) if every_keyword else None
        )
        self._ctx_dispatch: tuple[bool, ...] = tuple(
            any(d.name in self._context for d in b.dets) for b in table
        )
        self._ctx_everyone: bool = bool(self._context)
        self._gates: dict[str, tuple[re.Pattern[str], re.Pattern[str]]] = _gates(self._detectors)
        self._gate_dispatch: tuple[bool, ...] = tuple(
            any(d.name in self._gates for d in b.dets) for b in table
        )
        self._gate_everyone: bool = bool(self._gates)
        # Detectors that cut a failing candidate back to a valid shorter form
        # (validate=True only), per dispatch entry like the context flags.
        self._retreat_dispatch: tuple[bool, ...] = tuple(
            any(d._retreat_seps for d in b.dets) for b in table
        )
        self._retreat_everyone: bool = any(d._retreat_seps for d in self._main)
        self._retreat: bool = validate and self._retreat_everyone

    def scan(self, text: str) -> list[Match]:
        return self._scan(text)[0]

    def _scan(
        self, text: str, hint: str | None = None
    ) -> tuple[list[Match], frozenset[tuple[int, int]]]:
        # hint is the JSON key the text sits under, if any. Returns the matches,
        # and the spans of floor fragments: parts of a match on the original text
        # that a folded match covers only partly. A mask hides those as a fixed
        # run. clean() goes through this method, not scan(), so
        # a subclass that overrides scan() does not change what clean() redacts.
        # The spans are taken before _merge_grouped, which is safe: that merge
        # only keeps or drops main matches and never changes their spans, and a
        # kept match that overlaps a redactable value is masked as a fixed run
        # by _mask_text anyway.
        results, fixed = self._scan_main(text, hint)
        if self._grouped:
            results = self._merge_grouped(text, results)
        return results, fixed

    def _strong(self, m: Match) -> bool:
        # A match that clean() would redact.
        return m.valid or not self._validate

    def _grouped_candidates(self, text: str) -> list[Match]:
        if text.isascii() or FOLDABLE.search(text) is None:
            return self._scan_grouped_text(text)
        view = View(text).fold()
        span = view.span
        folded: list[Match] = []
        for m in self._scan_grouped_text(view.text):
            s, e = span(m.start, m.end)
            folded.append(Match(m.name, m.token, s, e, text[s:e], m.valid))
        folded.sort(key=lambda m: (m.start, -m.end))
        floor = self._scan_grouped_text(text)
        merged, _ = self._merge_floor(
            text,
            self._resolve_grouped(folded),
            self._resolve_grouped(floor, keep_weak=False),
        )
        merged.sort(key=lambda m: (m.start, -m.end))
        return merged

    def _scan_grouped_text(self, text: str) -> list[Match]:
        out: list[Match] = []
        for det in self._grouped:
            check = partial(_checked, det.validate)
            memo: dict[str, Any] = {}
            pos = 0
            while True:
                dm = det.pattern.search(text, pos)
                if dm is None:
                    break
                nxt = dm.end() if dm.end() > dm.start() else dm.start() + 1
                pos = nxt
                for s, e, valid, shown in _checked_spans(det, text, dm, check, memo):
                    if shown:
                        out.append(Match(det.name, det.token, s, e, text[s:e], valid))
                    # A rejected value is searched again, so a credential nested in it
                    # (TOKEN="{password=...}") is still found.
                    if not valid and dm.start() < s < pos:
                        pos = s
        out.sort(key=lambda m: (m.start, -m.end))
        return out

    def _resolve_grouped(self, cands: list[Match], *, keep_weak: bool = True) -> list[Match]:
        strong = self._strong
        kept_strong: list[Match] = []
        end = -1
        last_empty = -1
        for m in cands:
            if not strong(m):
                continue
            if m.start < end or (m.start == m.end == last_empty):
                continue
            kept_strong.append(m)
            if m.start == m.end:
                last_empty = m.start
            else:
                end = m.end
        if not keep_weak or len(kept_strong) == len(cands):
            return kept_strong
        s_ends = [m.end for m in kept_strong]
        out = list(kept_strong)
        for m in cands:
            if strong(m):
                continue
            i = bisect_right(s_ends, m.start)
            if i < len(kept_strong) and _overlaps(m, kept_strong[i]):
                continue
            out.append(m)
        out.sort(key=lambda m: (m.start, -m.end))
        return out

    def _merge_grouped(self, text: str, main: list[Match]) -> list[Match]:
        # Main-scan matches keep their label on overlap. A redactable value still
        # wins when it covers every redactable match it overlaps and is longer, or
        # on an identical span when prefer ranks it higher. When it loses, the parts
        # of the value outside the main matches are redacted as fragments, so no
        # character of the value stays visible. Both lists are sorted, so bisect
        # finds the overlapping main matches.
        cands = self._grouped_candidates(text)
        if not cands:
            return main
        starts = [m.start for m in main]
        ends = [m.end for m in main]
        dropped: set[int] = set()
        added: list[Match] = []
        claimed_end = -1
        last_weak: Match | None = None
        for cand in cands:
            s, e = cand.start, cand.end
            strong = self._strong(cand)
            if s < claimed_end:
                if last_weak is None or not strong:
                    continue
                added.pop()
            last_weak = None
            idx = [
                i for i in range(bisect_right(ends, s), bisect_left(starts, e)) if i not in dropped
            ]
            if idx and not strong:
                continue
            blockers = [i for i in idx if self._strong(main[i])]
            if self._value_wins(cand, [main[i] for i in blockers]):
                dropped.update(idx)
                added.append(cand)
                if not strong:
                    last_weak = cand
            else:
                dropped.update(i for i in idx if i not in blockers)
                pos = s
                for i in blockers:
                    b = main[i]
                    if b.start > pos:
                        added.append(self._fragment(cand, text, pos, b.start))
                    pos = max(pos, b.end)
                if pos < e:
                    added.append(self._fragment(cand, text, pos, e))
            claimed_end = e
        kept = [m for i, m in enumerate(main) if i not in dropped]
        return sorted(kept + added, key=lambda m: m.start)

    @staticmethod
    def _fragment(cand: Match, text: str, start: int, end: int) -> Match:
        return Match(cand.name, cand.token, start, end, text[start:end], cand.valid)

    def _value_wins(self, cand: Match, blockers: list[Match]) -> bool:
        if any(b.start < cand.start or b.end > cand.end for b in blockers):
            return False
        same = [b for b in blockers if (b.start, b.end) == (cand.start, cand.end)]
        if not same:
            return True
        rank = self._prefer_rank
        return bool(rank) and rank[cand.name] < rank[same[0].name]

    def _scan_main(
        self, text: str, hint: str | None = None
    ) -> tuple[list[Match], frozenset[tuple[int, int]]]:
        # Detectors see the folded view (docs/api.md, Folded characters and separators): text
        # with no foldable character is scanned as is. Otherwise the folded
        # matches are mapped back to the original, and the same scan on the
        # original text without folding (the floor) adds whatever the folded
        # matches leave in clear, so folding never redacts less.
        if not self._main:
            return [], _NO_FIXED
        parts: set[tuple[int, int]] = set()
        if text.isascii() or FOLDABLE.search(text) is None:
            return self._scan_text(text, self._retreat, hint, parts), frozenset(parts)
        view = View(text).fold()
        span = view.span
        folded: list[Match] = []
        for m in self._scan_text(view.text, self._retreat, hint, parts):
            s, e = span(m.start, m.end)
            folded.append(Match(m.name, m.token, s, e, text[s:e], m.valid))
        floor_parts: set[tuple[int, int]] = set()
        floor = self._scan_text(text, self._retreat, hint, floor_parts)
        merged, fixed = self._merge_floor(text, folded, floor)
        if parts or floor_parts:
            # The merge may have widened a folded part by removed characters.
            starts = [m.start for m in merged]
            for a, b in parts:
                m = merged[bisect_right(starts, span(a, b)[0]) - 1]
                floor_parts.add((m.start, m.end))
            fixed = fixed | floor_parts
        return merged, fixed

    def _merge_floor(
        self, text: str, folded: list[Match], floor: list[Match]
    ) -> tuple[list[Match], frozenset[tuple[int, int]]]:
        # Both lists are sorted and strong matches within each do not overlap.
        # A strong floor match is kept where no strong folded match covers it:
        # whole when none overlaps it, else as fragments over uncovered parts,
        # except leading/trailing/bridging spans of removed format characters
        # widen the adjacent strong folded match instead of emitting fragments.
        strong = self._strong
        cover = [m for m in folded if m.end > m.start and strong(m)]
        empty = [m for m in folded if m.end == m.start and strong(m)]
        empty_pos = {m.start for m in empty}
        starts = [m.start for m in cover]
        ends = [m.end for m in cover]
        kept: list[Match] = []
        fixed: set[tuple[int, int]] = set()
        widened: set[int] = set()
        fixed_cover: set[int] = set()
        for r in floor:
            if not strong(r):
                continue
            s, e = r.start, r.end
            if s == e:
                i = bisect_right(ends, s)
                if not (i < len(cover) and starts[i] <= s) and s not in empty_pos:
                    kept.append(r)
                continue
            lo = bisect_right(ends, s)
            hi = bisect_left(starts, e)
            if lo == hi:
                kept.append(r)
                continue
            if r.name in self._fixed_mask:
                for i in range(lo, hi):
                    if cover[i].name not in self._fixed_mask:
                        fixed_cover.add(i)
            pos = s
            for i in range(lo, hi):
                if starts[i] > pos:
                    a, b = pos, starts[i]
                    if _GONE.fullmatch(text, a, b) is not None:
                        if i == lo:
                            starts[i] = a
                            widened.add(i)
                        else:
                            ends[i - 1] = b
                            widened.add(i - 1)
                    else:
                        kept.append(Match(r.name, r.token, a, b, text[a:b], r.valid))
                        fixed.add((a, b))
                pos = max(pos, ends[i])
            if pos < e:
                a, b = pos, e
                if _GONE.fullmatch(text, a, b) is not None:
                    ends[hi - 1] = b
                    widened.add(hi - 1)
                else:
                    kept.append(Match(r.name, r.token, a, b, text[a:b], r.valid))
                    fixed.add((a, b))
        if not kept and not widened and not fixed_cover:
            return folded, _NO_FIXED
        for i in widened:
            m = cover[i]
            a, b = starts[i], ends[i]
            cover[i] = Match(m.name, m.token, a, b, text[a:b], m.valid)
        for i in fixed_cover:
            fixed.add((starts[i], ends[i]))
        if not kept and not widened:
            return folded, frozenset(fixed)
        if widened and empty:
            kept_empty: list[Match] = []
            for em in empty:
                j = bisect_right(ends, em.start)
                if j < len(cover) and starts[j] < em.start < ends[j]:
                    continue
                kept_empty.append(em)
            empty = kept_empty
        non_empty = sorted(
            [m for m in kept if m.end > m.start] + cover, key=lambda m: (m.start, m.end)
        )
        ne_ends = [m.end for m in non_empty]
        out = sorted(kept + cover + empty, key=lambda m: (m.start, m.end))
        for m in folded:
            if not strong(m):
                i = bisect_right(ne_ends, m.start)
                if i < len(non_empty) and _overlaps(m, non_empty[i]):
                    continue
                out.append(m)
        out.sort(key=lambda m: (m.start, m.end))
        return out, frozenset(fixed)

    def _scan_text(
        self,
        text: str,
        retreat: bool,
        hint: str | None = None,
        parts: set[tuple[int, int]] | None = None,
    ) -> list[Match]:
        # Equivalent to: at each position where some detector pattern matches,
        # earliest first, skip it when a digit follows "<digit>.", match every
        # detector there, drop the candidates whose needs_context finds no keyword
        # before the position and none in hint, keep the valid candidates
        # when validate=True and any is valid, then take the longest, then the
        # one whose context keyword sits nearest before the position, then the
        # best prefer rank, then the first in registry order. The lanes find
        # those positions; the dispatch table skips detectors that cannot start
        # at the character found and matches the rest in one regex call; the
        # candidates are validated in preference order only until the winner is
        # known, and each (detector, value) pair is validated once per scan.
        # Keywords are searched only when two or more candidates tie on the
        # winner's span, and then validate only the candidates they point to.
        # A position with no candidate left moves on as if nothing matched.
        # The spans of matches that are only part of a value are added to parts.
        results: list[Match] = []
        invalid: list[Match] = []
        if not self._main:
            return results
        text_len = len(text)
        none = text_len + 1
        lanes = self._lanes
        nxt = [_next_trigger(lane, text, 0, none) for lane in lanes]
        lane_ids = range(len(lanes))
        dispatch = self._dispatch
        ctx_dispatch = self._ctx_dispatch
        gate_dispatch = self._gate_dispatch
        retreat_dispatch = self._retreat_dispatch
        validate = self._validate
        rank = self._prefer_rank
        order = (lambda c: (-c[1], rank[c[0].name])) if rank else (lambda c: -c[1])
        memo: dict[tuple[str, str], bool] = {}
        # For each match of a _may_cut detector, by its start: the starts of its groups
        # where some detector pattern matches, if any.
        inner: dict[int, set[int]] = {}
        pos = 0
        while pos <= text_len:
            start = none
            for i in lane_ids:
                t = nxt[i]
                if t < pos:
                    t = nxt[i] = _next_trigger(lanes[i], text, pos, none)
                if t < start:
                    start = t
            if start == none:
                break
            if start < text_len:
                c = text[start]
                if (
                    start > 1
                    and text[start - 1] == "."
                    and "0" <= c <= "9"
                    and "0" <= text[start - 2] <= "9"
                ):
                    # The fraction in -3.7037902 never starts a match.
                    pos = start + 1
                    continue
                slot = min(ord(c), 128)
                bucket = dispatch[slot]
                has_ctx = ctx_dispatch[slot]
                gated = gate_dispatch[slot]
                may_retreat = retreat and retreat_dispatch[slot]
            else:
                bucket = self._everyone
                has_ctx = self._ctx_everyone
                gated = self._gate_everyone
                may_retreat = retreat and self._retreat_everyone
            cands = bucket.candidates(text, start)
            if gated and cands:
                cands = self._ungated(text, start, cands, hint)
            if not cands:
                # The lanes run with ASCII semantics and the detector patterns
                # with their own flags, so a position can come up empty, as it
                # could with the single combined regex before.
                pos = start + 1
                continue
            if may_retreat:
                # A failing candidate is replaced by its longest valid shorter
                # form; the sort below then ranks it by its new end.
                for ci, (det, end) in enumerate(cands):
                    if det._retreat_seps:
                        k = _retreat(det, text, start, end, memo)
                        if k != end:
                            cands[ci] = (det, k)
            tied = len(cands) > 1
            if tied:
                cands.sort(key=order)
            if validate:
                w = 0
                for det, end in cands:
                    value = text[start:end]
                    key = (det.name, value)
                    ok = memo.get(key)
                    if ok is None:
                        ok = memo[key] = _checked(det.validate, value)
                    if ok:
                        valid = True
                        break
                    w += 1
                else:
                    w = 0
                    det, end = cands[0]
                    value = text[start:end]
                    valid = False
                if has_ctx and tied:
                    pick = self._by_context(text, start, cands, w, memo, valid)
                    if pick != w:
                        det, end = cands[pick]
                        value = text[start:end]
            else:
                pick = (
                    self._by_context(text, start, cands, 0, memo, False) if has_ctx and tied else 0
                )
                det, end = cands[pick]
                value = text[start:end]
                key = (det.name, value)
                ok = memo.get(key)
                if ok is None:
                    ok = memo[key] = _checked(det.validate, value)
                valid = ok
            match = Match(det.name, det.token, start, end, value, valid)
            if validate and not valid:
                # An invalid candidate must not hide a valid one that starts
                # inside it, so keep scanning from the next character.
                invalid.append(match)
                pos = start + 1
                continue
            results.append(match)
            pos = end if end > start else start + 1
            if det._may_cut and not value.isalnum():
                for i in lane_ids:
                    t = nxt[i]
                    if t <= start:
                        t = _next_trigger(lanes[i], text, start + 1, none)
                    while t < end:
                        if text[t - 1] in _GROUP_SEPS:
                            inner.setdefault(start, set()).add(t)
                        t = _next_trigger(lanes[i], text, t + 1, none)
                    nxt[i] = t
        if inner:
            cut_parts = self._cover_cut(text, results, inner, retreat, hint, memo)
            results = cut_parts[0]
            if parts is not None:
                parts |= cut_parts[1]
        if invalid:
            results = _merge_invalid(results, invalid)
        return results

    def _cover_cut(
        self,
        text: str,
        results: list[Match],
        inner: dict[int, set[int]],
        retreat: bool,
        hint: str | None,
        memo: dict[tuple[str, str], bool],
    ) -> tuple[list[Match], set[tuple[int, int]]]:
        # A match of a _may_cut detector may end inside another value that starts at one
        # of its groups, as a card made of one Aadhaar number and the first group of the
        # next does. When both are lines that read as values of their own, one match for
        # each line replaces it. Otherwise every match stays as it is, and what the
        # matches leave visible of the other value is added as a part of that value. No
        # letter or digit that was covered is left out. Also returns the spans of the parts.
        out: list[Match] = []
        parts: set[tuple[int, int]] = set()
        n = len(results)
        i = pos = tried = 0
        cut: Match | None = None
        while True:
            m = results[i] if i < n else None
            if cut is not None and cut.end > pos:
                stop = cut.end if m is None else min(m.start, cut.end)
                part = _part(cut, text, pos, stop)
                if part is not None:
                    out.append(part)
                    parts.add((part.start, part.end))
            if m is None:
                return out, parts
            found = [m]
            after = i + 1
            starts = sorted(inner.get(m.start, ()))
            if starts and i >= tried:
                tried, lines = self._cut_lines(text, results, i, retreat, hint, memo)
                if lines:
                    found, after = lines, tried
                    for r in results[i + 1 : after]:
                        starts += inner.get(r.start, ())
                    for r in lines:
                        if r.name in self._may_cut:
                            starts += [
                                k
                                for k in range(r.start + 1, r.end)
                                if text[k - 1] in _GROUP_SEPS and text[k] not in _GROUP_SEPS
                            ]
            i = after
            out.extend(found)
            pos = max(pos, found[-1].end)
            for start in starts:
                past = pos if cut is None else max(pos, cut.end)
                cut = self._match_at(text, start, retreat, hint, memo, past=past) or cut

    def _cut_lines(
        self,
        text: str,
        results: list[Match],
        i: int,
        retreat: bool,
        hint: str | None,
        memo: dict[tuple[str, str], bool],
    ) -> tuple[int, list[Match]]:
        # The span of results[i] grows to the end of each value that starts on a later line
        # of it, over any result in between. Returns one match for each line of that span
        # (none when a line is not one value) and the index of the first result after it.
        m = results[i]
        n = len(results)
        k = i + 1
        pos, end = m.start, m.end
        while (brk := _LINE_BREAK.search(text, pos, end)) is not None:
            pos = brk.end()
            other = self._match_at(text, pos, retreat, hint, memo, past=end)
            if other is None:
                continue
            end = other.end
            while k < n and results[k].start < end:
                end = max(end, results[k].end)
                k += 1
        lines = self._by_line(text, m.start, end, retreat, hint, memo) if end > m.end else []
        return k, lines

    def _by_line(
        self,
        text: str,
        start: int,
        end: int,
        retreat: bool,
        hint: str | None,
        memo: dict[tuple[str, str], bool],
    ) -> list[Match]:
        # One match for each line of text[start:end], or [] when a line is not one value.
        out: list[Match] = []
        while True:
            m = self._match_at(text, start, retreat, hint, memo, one_line=True)
            if m is None:
                return []
            out.append(m)
            if m.end == end:
                return out
            brk = _LINE_BREAK.match(text, m.end, end)
            if brk is None:
                return []
            start = brk.end()

    def _match_at(
        self,
        text: str,
        start: int,
        retreat: bool,
        hint: str | None,
        memo: dict[tuple[str, str], bool],
        *,
        past: int = -1,
        one_line: bool = False,
    ) -> Match | None:
        # The match _scan_text would report at start, if clean() would redact it and it
        # ends after past. With one_line, only candidates without a line break count.
        if start >= len(text):
            return None
        cands = self._dispatch[min(ord(text[start]), 128)].candidates(text, start)
        if self._gates:
            cands = self._ungated(text, start, cands, hint)
        strong: list[tuple[Detector, int]] = []
        for det, end in cands:
            if end > past and retreat and det._retreat_seps:
                end = _retreat(det, text, start, end, memo)
            if end <= past:
                continue
            if one_line and _LINE_BREAK.search(text, start, end) is not None:
                continue
            if not self._validate or _checked(det.validate, text[start:end]):
                strong.append((det, end))
        if not strong:
            return None
        rank = self._prefer_rank
        strong.sort(key=lambda c: (-c[1], rank.get(c[0].name, 0)))
        det, end = strong[self._by_context(text, start, strong, 0, memo, False)]
        value = text[start:end]
        return Match(det.name, det.token, start, end, value, _checked(det.validate, value))

    def _ungated(
        self, text: str, start: int, cands: list[tuple[Detector, int]], hint: str | None
    ) -> list[tuple[Detector, int]]:
        gates = self._gates
        for det, _end in cands:
            if det.name in gates:
                break
        else:
            return cands
        out: list[tuple[Detector, int]] = []
        for det, end in cands:
            g = gates.get(det.name)
            if (
                g is None
                or g[0].fullmatch(text[start:end]) is None
                or _keyword_before(g[1], text, start, hint)
            ):
                out.append((det, end))
        return out

    def _by_context(
        self,
        text: str,
        start: int,
        cands: list[tuple[Detector, int]],
        w: int,
        memo: dict[tuple[str, str], bool],
        check: bool,
    ) -> int:
        # cands is sorted by (longest end, prefer rank, registry order) and w is
        # the current winner. Returns the index of the candidate tied with w on
        # its span whose keyword sits nearest before start, or w. With check,
        # w is valid and a candidate replaces it only when it is valid too;
        # otherwise every tied candidate is already settled (all invalid, or
        # validate=False) and no validator runs here.
        end = cands[w][1]
        a = w
        while a > 0 and cands[a - 1][1] == end:
            a -= 1
        b = w + 1
        n = len(cands)
        while b < n and cands[b][1] == end:
            b += 1
        if b - a < 2:
            return w
        context = self._context
        names = [cands[i][0].name for i in range(a, b)]
        pats = [(a + j, context[nm]) for j, nm in enumerate(names) if nm in context]
        if not pats:
            return w
        lo = start - _WINDOW if start > _WINDOW else 0
        cut = max(text.rfind("\n", lo, start), text.rfind("\r", lo, start))
        if cut >= lo:
            lo = cut + 1
        if lo >= start:
            return w
        stop = start + 1 if start < len(text) else start
        any_keyword = self._any_keyword
        if any_keyword is None or any_keyword.search(text, lo, stop) is None:
            return w
        rank = self._prefer_rank
        index = self._index
        hits: list[tuple[int, int, int, int]] = []
        wdist = _NO_HIT
        for i, pat in pats:
            dist = _nearest(pat, text, lo, stop, start)
            if dist is None:
                continue
            if i == w:
                wdist = dist
                continue
            det = cands[i][0]
            hits.append((dist, rank[det.name] if rank else 0, index[det.name], i))
        if not hits:
            return w
        wdet = cands[w][0]
        best = (wdist, rank[wdet.name] if rank else 0, index[wdet.name])
        hits.sort()
        for dist, r, idx, i in hits:
            if (dist, r, idx) >= best:
                break
            if check:
                det = cands[i][0]
                value = text[start:end]
                key = (det.name, value)
                ok = memo.get(key)
                if ok is None:
                    ok = memo[key] = _checked(det.validate, value)
                if not ok:
                    continue
            return i
        return w

    def clean(self, text: str, *, token_map: TokenMap | None = None) -> str:
        tm = self._token_map(token_map)
        if tm is not None and self._kind == _TOKEN:
            self._reserve(text, tm)
        return self._clean_text(text, tm)

    def _token_map(self, token_map: TokenMap | None) -> TokenMap | None:
        # The map a clean() or clean_json() call records into, or None.
        kind = self._kind
        if token_map is not None:
            _check_token_map(kind, self._stable_tokens, self._token_format)
            return token_map
        persistent = self._persistent_token_map
        if kind == _HASH:
            return persistent
        if kind == _TOKEN and self._stable_tokens:
            return persistent if persistent is not None else TokenMap()
        return None

    def _reserve(self, obj: Any, tm: TokenMap) -> None:
        # A token already written in the input keeps its number to itself: a value
        # given the same token could not be told from the literal by restore.
        if isinstance(obj, str):
            head, name, _tail = self._token_format.partition("{name}")
            if not name or head not in obj:
                return
            if self._literals is None:
                self._literals = _literals(self._token_format, self._detectors)
            for m in self._literals.pattern.finditer(obj):
                for detector_name in self._literals.names[m.group(1)]:
                    tm._reserve(detector_name, m.group(2))
        elif isinstance(obj, dict):
            for k, v in obj.items():
                if isinstance(k, str):
                    self._reserve(k, tm)
                self._reserve(v, tm)
        elif isinstance(obj, (list, tuple)):
            for v in obj:
                self._reserve(v, tm)

    def _clean_text(self, text: str, tm: TokenMap | None, hint: str | None = None) -> str:
        matches, fixed = self._scan(text, hint)
        if self._validate:
            matches = [m for m in matches if m.valid]
        if self._kind == _MASK:
            return self._mask_text(text, matches, fixed)

        parts: list[str] = []
        pos = 0
        for m in matches:
            parts.append(text[pos : m.start])
            parts.append(self._render(m, tm))
            pos = m.end
        parts.append(text[pos:])
        return "".join(parts)

    def _mask_text(
        self, text: str, matches: list[Match], fixed_spans: frozenset[tuple[int, int]]
    ) -> str:
        mask = self._mask
        assert mask is not None
        fixed = self._fixed_mask
        # A main-scan match that kept its label over part of a value-group value
        # (a credential) carries that part, so it is hidden as a fixed run too.
        values = (
            [(c.start, c.end) for c in self._grouped_candidates(text) if self._strong(c)]
            if self._grouped and matches
            else []
        )
        starts = [s for s, _ in values]
        reach: list[int] = []
        for _, e in values:
            reach.append(max(reach[-1], e) if reach else e)
        parts: list[str] = []
        pos = 0
        for m in matches:
            parts.append(text[pos : m.start])
            i = bisect_left(starts, m.end) - 1
            if (
                m.name in fixed
                or (i >= 0 and reach[i] > m.start)
                or (m.start, m.end) in fixed_spans
            ):
                parts.append(mask._fixed())
            else:
                parts.append(mask._apply(m.value))
            pos = m.end
        parts.append(text[pos:])
        return "".join(parts)

    def _render(self, m: Match, tm: TokenMap | None) -> str:
        kind = self._kind
        if kind != _TOKEN:
            return self._render_other(kind, m, tm)
        if tm is None:
            return self._token_format.replace("{name}", m.token)
        normalized = self._normalized(m)
        idx = tm.get(m.name, normalized)
        token = self._token_format.replace("{name}", f"{m.token}_{idx}")
        tm._record(token, m.name, normalized, m.value)
        return token

    def _normalized(self, m: Match) -> str:
        # Folded spellings of one value (Arabic-Indic and ASCII digits, NBSP and
        # space) share a token; the map still keeps the first raw value.
        det = self._det_by_name[m.name]
        try:
            return det.normalize(fold_text(m.value))
        except Exception:
            return m.value

    def _render_other(self, kind: str, m: Match, tm: TokenMap | None) -> str:
        if kind == _MASK:
            mask = self._mask
            assert mask is not None
            return mask._fixed() if m.name in self._fixed_mask else mask._apply(m.value)
        if kind == _HASH:
            h = self._hash
            assert h is not None
            form = self._digest_forms[m.name]
            # Folded spellings share a digest; ASCII values hash as before.
            value = m.value
            if form != _EXACT:
                value = fold_text(value)
                if m.name == "intl_email":
                    value = _at(value)
            digest = h._digest(value, form)
            token = self._token_format.replace("{name}", f"{m.token}_{digest}")
            if tm is not None:
                tm._record(token, m.name, _canonical(value, form), m.value)
            return token
        fn = self._fn
        assert fn is not None
        out = fn(m)
        if not isinstance(out, str):
            raise TypeError(f"strategy callable must return str, not {type(out).__name__}")
        return out

    def _keyed_list(self, key: object, value: object) -> bool:
        det = self._keyed
        return (
            det is not None
            and isinstance(value, (list, tuple))
            and isinstance(key, str)
            and det.match_key(key)
        )

    def _json_secret(self, key: object, value: object) -> Match | None:
        # Key-aware JSON: a string (or a 4+ digit integer) under a key the
        # key_aware detector recognises is a secret as a whole.
        det = self._keyed
        if det is None or not isinstance(key, str) or isinstance(value, bool):
            return None
        if isinstance(value, int):
            raw = str(value)
            if len(raw.lstrip("-")) < 4:
                return None
            valid = True
        elif isinstance(value, str):
            raw = value
            valid = _checked(det.validate_keyed, value)
        else:
            return None
        if not det.match_key(key):
            return None
        m = Match(det.name, det.token, 0, len(raw), raw, valid)
        return m if self._strong(m) else None

    def clean_json(self, obj: Any, *, token_map: TokenMap | None = None) -> Any:
        # One map for the whole object, so two fields never share a token for
        # different values.
        tm = self._token_map(token_map)
        if tm is not None and self._kind == _TOKEN:
            self._reserve(obj, tm)
        return self._clean_json(obj, tm)

    def _clean_json(self, obj: Any, tm: TokenMap | None, hint: str | None = None) -> Any:
        # hint: the nearest enclosing string dict key; lists pass it on.
        if isinstance(obj, str):
            return self._clean_text(obj, tm, hint)
        if isinstance(obj, dict):
            return {k: self._clean_json_item(k, v, tm) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._clean_json(v, tm, hint) for v in obj]
        if isinstance(obj, tuple):
            return tuple(self._clean_json(v, tm, hint) for v in obj)
        return obj

    def _clean_json_item(self, key: object, value: Any, tm: TokenMap | None) -> Any:
        if self._keyed_list(key, value):
            items = [self._clean_json_item(key, v, tm) for v in value]
            return items if isinstance(value, list) else tuple(items)
        m = self._json_secret(key, value)
        if m is None:
            return self._clean_json(value, tm, key if isinstance(key, str) else None)
        return self._render(m, tm)

    def scan_json(self, obj: Any) -> list[Match]:
        results: list[Match] = []
        self._scan_json_walk(obj, "", results)
        return results

    def _scan_json_walk(
        self, obj: Any, path: str, results: list[Match], hint: str | None = None
    ) -> None:
        if isinstance(obj, str):
            for m in self._scan(obj, hint)[0]:
                results.append(dataclasses.replace(m, path=path))
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                sk = _format_key(k)
                child = f"{path}.{sk}" if path and not sk.startswith("[") else f"{path}{sk}"
                self._scan_json_item(k, v, child, results)
            return
        if isinstance(obj, (list, tuple)):
            for i, v in enumerate(obj):
                child = f"{path}[{i}]"
                self._scan_json_walk(v, child, results, hint)
            return

    def _scan_json_item(self, key: object, value: Any, path: str, results: list[Match]) -> None:
        if self._keyed_list(key, value):
            for i, v in enumerate(value):
                self._scan_json_item(key, v, f"{path}[{i}]", results)
            return
        secret = self._json_secret(key, value)
        if secret is not None:
            results.append(dataclasses.replace(secret, path=path))
            return
        self._scan_json_walk(value, path, results, key if isinstance(key, str) else None)


def map_format_error(token_format: str) -> str | None:
    # restore matches the keys of a custom token_format literally, so a token
    # needs a delimiter on each side: with "{name}" alone, ES_DNI_1 would also
    # replace the start of ES_DNI_12.
    i = token_format.find("{name}")
    if i < 0:
        return "a token_format used with a token_map must contain {name}"
    j = i + len("{name}")
    if (
        i == 0
        or j == len(token_format)
        or not (_delimiter(token_format[i - 1]) and _delimiter(token_format[j]))
    ):
        return (
            "a token_format used with a token_map needs a character that is not a "
            "letter, digit or _ right before and right after {name}, such as [{name}]"
        )
    return None


def _delimiter(c: str) -> bool:
    return not (c.isalnum() or c == "_")


def _check_token_map(kind: str, stable_tokens: bool, token_format: str) -> None:
    if kind in (_MASK, _CALL):
        raise ValueError(f"token_map does not apply to the {kind} strategy")
    if kind == _TOKEN and not stable_tokens:
        raise ValueError("token_map needs stable_tokens=True")
    error = map_format_error(token_format)
    if error:
        raise ValueError(error)


class _Literals(NamedTuple):
    # Matches a counter token of this token_format: group 1 is the token name, group 2
    # the number. names holds the detectors that count under each token name.
    pattern: re.Pattern[str]
    names: dict[str, list[str]]


def _literals(token_format: str, dets: list[Detector]) -> _Literals:
    # The whole registry, not only the scrubber's own detectors: another scrubber may
    # number them in the same TokenMap later.
    names: dict[str, list[str]] = {}
    for name, d in {**get_registry(), **{d.name: d for d in dets}}.items():
        names.setdefault(d.token, []).append(name)
    head, *between, tail = map(re.escape, token_format.split("{name}"))
    body = f"({_trie_regex(list(names))})_([1-9][0-9]*)"
    again = "".join(part + r"(?:\1_\2)" for part in between)
    # The end is only looked at, so it can also start the next literal.
    return _Literals(re.compile(f"{head}{body}{again}(?={tail})"), names)


class _Bucket(NamedTuple):
    dets: tuple[Detector, ...]
    # Matches at any position and captures, in group groups[i], what
    # dets[i].pattern.match would match there; group -1 marks a detector that
    # stands alone and is matched with its own pattern. None when no combined
    # matcher is used.
    matcher: re.Pattern[str] | None
    groups: tuple[int, ...]
    alone: bool

    def candidates(self, text: str, start: int) -> list[tuple[Detector, int]]:
        m = self.matcher.match(text, start) if self.matcher is not None else None
        if m is None:
            out: list[tuple[Detector, int]] = []
            for det in self.dets:
                dm = det.pattern.match(text, start)
                if dm is not None:
                    out.append((det, dm.end()))
            return out
        regs = m.regs
        if not self.alone:
            return [
                (det, regs[g][1])
                for det, g in zip(self.dets, self.groups, strict=True)
                if regs[g][0] >= 0
            ]
        out = []
        for det, g in zip(self.dets, self.groups, strict=True):
            if g < 0:
                dm = det.pattern.match(text, start)
                if dm is not None:
                    out.append((det, dm.end()))
            elif regs[g][0] >= 0:
                out.append((det, regs[g][1]))
        return out


@lru_cache(maxsize=256)
def _bucket(dets: tuple[Detector, ...]) -> _Bucket:
    # Each detector pattern sits in an optional lookahead with a capture, so one
    # match call tries every detector at a position with the regex engine's own
    # backtracking, exactly as a separate match call would. Scoped flags keep
    # each pattern's own ASCII or Unicode semantics. Patterns that must stand
    # alone (group references, global inline flags) keep their own match call.
    solo = [stands_alone(d.pattern.pattern, int(d.pattern.flags)) for d in dets]
    if len(dets) - sum(solo) < 2:
        return _Bucket(dets, None, (), False)
    parts: list[str] = []
    groups: list[int] = []
    g = 1
    for d, alone in zip(dets, solo, strict=True):
        if alone:
            groups.append(-1)
            continue
        src = d.pattern.pattern
        if d.pattern.flags & re.ASCII:
            src = f"(?a:{src})"
        parts.append(f"(?:(?=({src}))|)")
        groups.append(g)
        g += 1 + d.pattern.groups
    try:
        matcher = re.compile("".join(parts))
    except re.error:
        return _Bucket(dets, None, (), False)
    return _Bucket(dets, matcher, tuple(groups), any(solo))


class _Lane(NamedTuple):
    offset: int
    pattern: re.Pattern[str]
    at_start: re.Pattern[str] | None


def _own_lane(source: str, flags: int) -> _Lane:
    # A pattern searched on its own, with the lanes' ASCII semantics when its
    # own inline flags allow them.
    try:
        return _Lane(0, re.compile(searchable(source), _SAFE_FLAGS), None)
    except (re.error, ValueError):
        # ValueError: a global (?u) clashes with the lanes' ASCII flag.
        return _Lane(0, re.compile(searchable(source), flags), None)


@lru_cache(maxsize=64)
def _lanes(patterns: tuple[tuple[str, int], ...]) -> tuple[_Lane, ...]:
    # Together the lanes match at exactly the positions where some detector
    # pattern (compiled with ASCII semantics) matches. Patterns that must stand
    # alone get a lane each. If the shared lanes cannot compile, for instance
    # when two patterns use the same group name, every pattern gets its own
    # lane, which finds the same positions, only more slowly.
    shared = [src for src, flags in patterns if not stands_alone(src, flags)]
    alone = [_own_lane(src, flags) for src, flags in patterns if stands_alone(src, flags)]
    if not shared:
        return tuple(alone)
    try:
        lanes = [
            _Lane(
                spec.offset,
                re.compile(spec.source, _SAFE_FLAGS),
                re.compile(spec.at_start, _SAFE_FLAGS) if spec.at_start else None,
            )
            for spec in plan_lanes(shared, _SAFE_FLAGS)
        ]
    except re.error:
        return tuple(_own_lane(src, flags) for src, flags in patterns)
    return (*lanes, *alone)


def _next_trigger(lane: _Lane, text: str, pos: int, none: int) -> int:
    # The first trigger position >= pos in this lane, or ``none``.
    k = lane.offset
    if k >= 0:
        m = lane.pattern.search(text, pos + k)
        return m.start() - k if m is not None else none
    if pos == 0:
        if lane.at_start is not None and lane.at_start.match(text, 0) is not None:
            return 0
        pos = 1
    m = lane.pattern.search(text, pos + k)
    return m.start() - k if m is not None else none


def _retreat(
    det: Detector, text: str, start: int, end: int, memo: dict[tuple[str, str], bool]
) -> int:
    # The end of the longest valid form of the candidate text[start:end]: the
    # candidate itself when it validates, else the longest shorter match that
    # ends between a letter or digit and one of the detector's separators.
    value = text[start:end]
    key = (det.name, value)
    ok = memo.get(key)
    if ok is None:
        ok = memo[key] = _checked(det.validate, value)
    if ok:
        return end
    seps = det._retreat_seps
    pattern = det.pattern
    for k in range(end - 1, start, -1):
        if text[k] not in seps or not text[k - 1].isalnum():
            continue
        if pattern.fullmatch(text, start, k) is None:
            continue
        value = text[start:k]
        key = (det.name, value)
        ok = memo.get(key)
        if ok is None:
            ok = memo[key] = _checked(det.validate, value)
        if ok:
            return k
    return end


_default: Scrubber | None = None
_default_lock = threading.Lock()


def _get_default() -> Scrubber:
    global _default
    if _default is None:
        with _default_lock:
            if _default is None:
                _default = Scrubber()
    return _default


def scan(text: str) -> list[Match]:
    """Return the matches the default Scrubber finds in ``text``, in order."""
    return _get_default().scan(text)


def clean(text: str) -> str:
    """Return ``text`` with each valid match replaced by its token (default Scrubber)."""
    return _get_default().clean(text)


def clean_json(obj: Any) -> Any:
    """Return a copy of ``obj`` with its string values cleaned (default Scrubber)."""
    return _get_default().clean_json(obj)


def scan_json(obj: Any) -> list[Match]:
    """Return the matches in the string values of ``obj``, each with its dotted path."""
    return _get_default().scan_json(obj)
