"""Frozen copy of the scan engine before the M2.6 speed-up.

It runs on a live Scrubber's detector lists and settings, so the equivalence
test can compare the current engine with this one on the same configuration.
Do not optimise this file: it is the behavioural reference. The context keyword
step from M2.1 is written here the plain way: every candidate is validated, and
every keyword pattern runs on every tie. Folding, retreat and the floor scan of
M6.3 (docs/api.md) are written from the documented rules, character by
character, without importing piigex._fold. The M6.6 start guard and keyword
gate are written the plain way too, in both the folded and the floor scan: a
digit after "<digit>." starts nothing, and a gated candidate without a keyword
before it is dropped before validation. Values cut by another match
(Detector._may_cut) are covered the plain way as well.
"""

from __future__ import annotations

import re
import unicodedata
from bisect import bisect_left, bisect_right
from collections.abc import Callable
from typing import Any

from piigex import Scrubber
from piigex.detectors.base import Detector
from piigex.types import Match

WINDOW = 48
BREAK = re.compile(r"[ \t]{0,8}(?:\r\n|\r|\n)[ \t]{0,8}")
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
        self._fixed_mask: frozenset[str] = frozenset(
            d.name
            for d in (*self._main, *self._grouped)
            if d.region == "secrets" or d.value_group is not None or d.key_aware
        )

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
            return self._scan_main(text, True, hint)
        index.append(len(text))
        mapped: list[Match] = []
        matches, parts = self._scan_main(folded, True, hint)
        for m in matches:
            start = index[m.start]
            end = index[m.end - 1] + 1 if m.end > m.start else start
            mapped.append(Match(m.name, m.token, start, end, text[start:end], m.valid))
        floor, floor_parts = self._scan_main(text, True, hint)
        merged, fixed = self._merge_floor(text, mapped, floor)
        for start in (index[a] for a, _ in parts):
            fixed |= {(m.start, m.end) for m in merged if m.start <= start < m.end}
        return merged, fixed | floor_parts

    def _merge_floor(
        self, text: str, folded: list[Match], floor: list[Match]
    ) -> tuple[list[Match], set[tuple[int, int]]]:
        cover = [m for m in folded if m.end > m.start and self._strong(m)]
        empty = [m for m in folded if m.end == m.start and self._strong(m)]
        empty_pos = {m.start for m in empty}
        starts = [m.start for m in cover]
        ends = [m.end for m in cover]
        kept: list[Match] = []
        fixed: set[tuple[int, int]] = set()
        widened: set[int] = set()
        fixed_cover: set[int] = set()
        for r in floor:
            if not self._strong(r):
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
                    if all(fold_char(c) == "" for c in text[a:b]):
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
                if all(fold_char(c) == "" for c in text[a:b]):
                    ends[hi - 1] = b
                    widened.add(hi - 1)
                else:
                    kept.append(Match(r.name, r.token, a, b, text[a:b], r.valid))
                    fixed.add((a, b))
        if not kept and not widened and not fixed_cover:
            return folded, set()
        for i in widened:
            m = cover[i]
            a, b = starts[i], ends[i]
            cover[i] = Match(m.name, m.token, a, b, text[a:b], m.valid)
        for i in fixed_cover:
            fixed.add((starts[i], ends[i]))
        if not kept and not widened:
            return folded, fixed
        if widened and empty:
            kept_empty: list[Match] = []
            for em in empty:
                j = bisect_right(ends, em.start)
                if j < len(cover) and starts[j] < em.start < ends[j]:
                    continue
                kept_empty.append(em)
            empty = kept_empty
        strong_out = sorted(kept + cover + empty, key=lambda m: (m.start, m.end))
        out = list(strong_out)
        non_empty = [k for k in strong_out if k.end > k.start]
        for m in folded:
            if not self._strong(m) and not any(overlaps(m, k) for k in non_empty):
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
        folded, index = fold(text)
        if folded == text:
            return self._scan_grouped_text(text)
        index.append(len(text))
        mapped: list[Match] = []
        for m in self._scan_grouped_text(folded):
            start = index[m.start]
            end = index[m.end - 1] + 1 if m.end > m.start else start
            mapped.append(Match(m.name, m.token, start, end, text[start:end], m.valid))
        mapped.sort(key=lambda m: (m.start, -m.end))
        floor = self._scan_grouped_text(text)
        merged, _ = self._merge_floor(
            text,
            self._resolve_grouped(mapped),
            self._resolve_grouped(floor, keep_weak=False),
        )
        merged.sort(key=lambda m: (m.start, -m.end))
        return merged

    def _scan_grouped_text(self, text: str) -> list[Match]:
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

    def _resolve_grouped(self, cands: list[Match], *, keep_weak: bool = True) -> list[Match]:
        kept_strong: list[Match] = []
        end = -1
        last_empty = -1
        for m in cands:
            if not self._strong(m):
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
        out = list(kept_strong)
        for m in cands:
            if not self._strong(m) and not any(overlaps(m, k) for k in kept_strong):
                out.append(m)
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

    def _scan_main(
        self, text: str, retreat: bool, hint: str | None = None
    ) -> tuple[list[Match], set[tuple[int, int]]]:
        results: list[Match] = []
        invalid: list[Match] = []
        if not self._main:
            return results, set()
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
            candidates = self._candidates(text, start, retreat, hint)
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
        results, parts = self._cover_cut(text, results, retreat, hint)
        if invalid:
            results = _merge_invalid(results, invalid)
        return results, parts

    def _candidates(
        self, text: str, start: int, retreat: bool, hint: str | None
    ) -> list[tuple[Detector, int, str, bool]]:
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
        return candidates

    def _cover_cut(
        self, text: str, results: list[Match], retreat: bool, hint: str | None
    ) -> tuple[list[Match], set[tuple[int, int]]]:
        def best(start: int, one_line: bool = False) -> Match | None:
            found = [
                c
                for c in self._candidates(text, start, retreat, hint)
                if (c[3] or not self._validate) and not (one_line and BREAK.search(c[2]))
            ]
            if not found:
                return None
            det, end, value, valid = self._pick(text, start, found, max(c[1] for c in found))
            return Match(det.name, det.token, start, end, value, valid)

        def line_starts(start: int, end: int) -> list[int]:
            return [b.end() for b in BREAK.finditer(text, start, end)]

        cuts = {d.name for d in self._main if d._may_cut}
        out: list[Match] = []
        inner: list[Match] = []
        lines: list[Match] = []
        done = -1
        for m in results:
            whole = m.name in cuts
            if whole:
                inner += self._values_inside(text, m, best)
            if m.start < done:
                if not lines:
                    out.append(m)
                continue
            lines = []
            if whole:
                # Grow until no result and no value on a later line crosses the end.
                end = m.end
                while True:
                    reach = [r.end for r in results if m.start <= r.start < end]
                    values = map(best, line_starts(m.start, end))
                    reach += [o.end for o in values if o is not None]
                    if max(reach) <= end:
                        break
                    end = max(reach)
                done = end
                if end > m.end:
                    found = [best(s, True) for s in (m.start, *line_starts(m.start, end))]
                    lines = [o for o in found if o is not None]
                    seen = {i for o in lines for i in range(o.start, o.end)}
                    if any(i not in seen and text[i].isalnum() for i in range(m.start, end)):
                        lines = []
            out += lines or [m]
            for o in lines:
                if o.name in cuts:
                    inner += self._values_inside(text, o, best)
        # Each gap between matches shows no letter or digit of a value cut by a match.
        parts: list[Match] = []
        gaps = zip([0, *(m.end for m in out)], [*(m.start for m in out), len(text)], strict=True)
        for a, b in gaps:
            cut = [v for v in inner if v.start < a < v.end]
            if not cut:
                continue
            v = max(cut, key=lambda v: v.end)
            shown = [i for i in range(a, min(b, v.end)) if text[i].isalnum()]
            if shown:
                e = v.end if v.end <= b else shown[-1] + 1
                parts.append(Match(v.name, v.token, shown[0], e, text[shown[0] : e], v.valid))
        both = sorted(out + parts, key=lambda m: m.start)
        return both, {(p.start, p.end) for p in parts}

    def _values_inside(
        self, text: str, m: Match, best: Callable[[int], Match | None]
    ) -> list[Match]:
        starts = [i for i in range(m.start + 1, m.end) if text[i - 1] in "- \t\r\n"]
        found = [best(i) for i in starts if text[i].isalnum()]
        return [v for v in found if v is not None and v.end > m.end]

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
