"""Frozen copy of the scan engine before the M2.6 speed-up.

It runs on a live Scrubber's detector lists and settings, so the equivalence
test can compare the current engine with this one on the same configuration.
Do not optimise this file: it is the behavioural reference. The context keyword
step from M2.1 is written here the plain way: every candidate is validated, and
every keyword pattern runs on every tie. Folding, retreat and the floor scan of
M6.3 (docs/specs/tolerant-matching.md) are written from the spec, character by
character, without importing piigex._fold. The M6.6 start guard and keyword
gate are written the plain way too, in both the folded and the floor scan: a
digit after "<digit>." starts nothing, and a gated candidate without a keyword
before it is dropped before validation.
"""

from __future__ import annotations

import re
import unicodedata
from bisect import bisect_left, bisect_right
from typing import Any

from piigex import Scrubber
from piigex.detectors.base import Detector
from piigex.types import Match

WINDOW = 48
REMOVED = {0x00AD, 0x034F, 0x061C, 0x180E, 0xFEFF, *range(0x200B, 0x2010)}
REMOVED |= {*range(0x202A, 0x202F), *range(0x2060, 0x2065), *range(0x2066, 0x206A)}


def fold_char(c: str) -> str:
    o = ord(c)
    if o < 128 or o > 0xFFFF:
        return c
    if o in REMOVED:
        return ""
    category = unicodedata.category(c)
    if category == "Zs":
        return " "
    if category in ("Zl", "Zp"):
        return "\n"
    if 0x2010 <= o <= 0x2015 or o == 0x2212:
        return "-"
    if 0xFF01 <= o <= 0xFF5E:
        return chr(o - 0xFEE0)
    digit = unicodedata.decimal(c, None)
    return c if digit is None else str(digit)


def fold(text: str) -> tuple[str, list[int]]:
    # The folded text, and for each of its characters the original index.
    out: list[str] = []
    index: list[int] = []
    for i, c in enumerate(text):
        f = fold_char(c)
        if f:
            out.append(f)
            index.append(i)
    return "".join(out), index


def overlaps(a: Match, b: Match) -> bool:
    return a.start < b.end and b.start < a.end


def keyword_regex(keywords: tuple[str, ...]) -> re.Pattern[str]:
    alternatives = sorted(keywords, key=len, reverse=True)
    body = "|".join(r"[ \-_.]+".join(re.escape(w) for w in k.split(" ")) for k in alternatives)
    return re.compile(r"(?<![^\W_])(?:" + body + r")(?![^\W\d_])", re.IGNORECASE)


def keyword_distance(pattern: re.Pattern[str], text: str, start: int) -> float:
    lo = start
    while lo > 0 and start - lo < WINDOW and text[lo - 1] not in "\r\n":
        lo -= 1
    hits = [m for m in pattern.finditer(text, lo, min(len(text), start + 1)) if m.end() <= start]
    return start - hits[-1].end() if hits else float("inf")


def _merge_invalid(valid: list[Match], invalid: list[Match]) -> list[Match]:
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


class ReferenceEngine:
    def __init__(self, scrubber: Scrubber) -> None:
        self._validate: bool = scrubber._validate
        self._prefer_rank: dict[str, int] = scrubber._prefer_rank
        self._main: list[Detector] = scrubber._main
        self._grouped: list[Detector] = scrubber._grouped
        self._init_context()
        if self._main:
            parts = [f"(?P<{d.name}>{d.pattern.pattern})" for d in self._main]
            self._pattern = re.compile("|".join(parts), re.ASCII)
        else:
            self._pattern = re.compile(r"(?!)")

    def _init_context(self) -> None:
        self._keywords: dict[str, re.Pattern[str]] = {
            d.name: keyword_regex(tuple(d.context)) for d in self._main if d.context
        }

    def scan(self, text: str) -> list[Match]:
        return self.scan_marked(text)[0]

    def scan_marked(
        self, text: str, hint: str | None = None
    ) -> tuple[list[Match], frozenset[tuple[int, int]]]:
        results, fixed = self._scan_folded(text, hint)
        if self._grouped:
            results = self._merge_grouped(text, results)
        return results, frozenset(fixed)

    def _scan_folded(self, text: str, hint: str | None) -> tuple[list[Match], set[tuple[int, int]]]:
        folded, index = fold(text)
        if folded == text:
            return self._scan_main(text, True, hint), set()
        index.append(len(text))
        mapped: list[Match] = []
        for m in self._scan_main(folded, True, hint):
            start = index[m.start]
            end = index[m.end - 1] + 1 if m.end > m.start else start
            mapped.append(Match(m.name, m.token, start, end, text[start:end], m.valid))
        floor = self._scan_main(text, True, hint)
        strong_mapped = [m for m in mapped if self._strong(m)]
        covered: set[int] = set()
        for m in strong_mapped:
            covered.update(range(m.start, m.end))
        kept: list[Match] = []
        fixed: set[tuple[int, int]] = set()
        for r in floor:
            if not self._strong(r):
                continue
            if r.start == r.end:
                if r.start not in covered and not any(
                    m.start == m.end == r.start for m in strong_mapped
                ):
                    kept.append(r)
                continue
            pieces: list[tuple[int, int]] = []
            for p in range(r.start, r.end):
                if p in covered:
                    continue
                if pieces and pieces[-1][1] == p:
                    pieces[-1] = (pieces[-1][0], p + 1)
                else:
                    pieces.append((p, p + 1))
            if pieces == [(r.start, r.end)]:
                kept.append(r)
                continue
            for a, b in pieces:
                kept.append(Match(r.name, r.token, a, b, text[a:b], r.valid))
                fixed.add((a, b))
        out = list(kept)
        for m in mapped:
            if not self._strong(m) and any(overlaps(m, k) for k in kept):
                continue
            out.append(m)
        out.sort(key=lambda m: (m.start, m.end))
        return out, fixed

    def _retreated(self, det: Detector, text: str, start: int, end: int) -> int | None:
        for k in range(end - 1, start, -1):
            if (
                text[k] in det._retreat_seps
                and text[k - 1].isalnum()
                and det.pattern.fullmatch(text, start, k)
                and det.validate(text[start:k])
            ):
                return k
        return None

    def _strong(self, m: Match) -> bool:
        return m.valid or not self._validate

    def _grouped_candidates(self, text: str) -> list[Match]:
        out: list[Match] = []
        for det in self._grouped:
            pos = 0
            memo: dict[str, Any] = {}
            while True:
                dm = det.pattern.search(text, pos)
                if dm is None:
                    break
                pos = dm.end() if dm.end() > dm.start() else dm.start() + 1
                for s, e, valid, shown in det._value_spans(text, dm, det.validate, memo):
                    if shown:
                        out.append(Match(det.name, det.token, s, e, text[s:e], valid))
                    if not valid and dm.start() < s < pos:
                        pos = s
        out.sort(key=lambda m: (m.start, -m.end))
        return out

    def _merge_grouped(self, text: str, main: list[Match]) -> list[Match]:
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

    def _scan_main(self, text: str, retreat: bool, hint: str | None = None) -> list[Match]:
        results: list[Match] = []
        invalid: list[Match] = []
        if not self._main:
            return results
        pos = 0
        text_len = len(text)
        while pos <= text_len:
            m = self._pattern.search(text, pos)
            if m is None:
                break
            start = m.start()
            if (
                1 < start < text_len
                and text[start] in "0123456789"
                and text[start - 1] == "."
                and text[start - 2] in "0123456789"
            ):
                pos = start + 1
                continue
            candidates: list[tuple[Detector, int, str, bool]] = []
            for det in self._main:
                dm = det.pattern.match(text, start)
                if dm is None:
                    continue
                value = dm.group(0)
                gate = det.needs_context
                keywords = keyword_regex(det.context) if gate is not None else None
                if (
                    keywords is not None
                    and gate is not None
                    and gate.fullmatch(value)
                    and keyword_distance(keywords, text, start) == float("inf")
                    and (hint is None or keywords.search(hint) is None)
                ):
                    continue
                valid = det.validate(value)
                end = dm.end()
                if retreat and self._validate and det._retreat_seps and not valid:
                    k = self._retreated(det, text, start, end)
                    if k is not None:
                        end, value, valid = k, text[start:k], True
                candidates.append((det, end, value, valid))
            if not candidates:
                pos = start + 1
                continue
            if self._validate:
                valid_candidates = [c for c in candidates if c[3]]
                if valid_candidates:
                    candidates = valid_candidates
            best = max(candidates, key=lambda c: c[1])
            best = self._pick(text, start, candidates, best[1])
            det, end, value, valid = best
            match = Match(
                name=det.name,
                token=det.token,
                start=start,
                end=end,
                value=value,
                valid=valid,
            )
            if self._validate and not valid:
                invalid.append(match)
                pos = start + 1
                continue
            results.append(match)
            pos = end if end > start else start + 1
        if invalid:
            results = _merge_invalid(results, invalid)
        return results

    def _pick(
        self, text: str, start: int, candidates: list[tuple[Detector, int, str, bool]], end: int
    ) -> tuple[Detector, int, str, bool]:
        # Nearest keyword, then prefer rank; min() keeps registry order on ties.
        longest = [c for c in candidates if c[1] == end]

        def key(c: tuple[Detector, int, str, bool]) -> tuple[float, int]:
            pattern = self._keywords.get(c[0].name)
            dist = keyword_distance(pattern, text, start) if pattern else float("inf")
            return dist, self._prefer_rank.get(c[0].name, 0)

        return min(longest, key=key)
