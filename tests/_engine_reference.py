"""Frozen copy of the scan engine before the M2.6 speed-up.

It runs on a live Scrubber's detector lists and settings, so the equivalence
test can compare the current engine with this one on the same configuration.
Do not optimise this file: it is the behavioural reference. The context keyword
step from M2.1 is written here the plain way: every candidate is validated, and
every keyword pattern runs on every tie. The M6.6 start guard and keyword gate
are written the same way: a digit after "<digit>." starts nothing, and a gated
candidate without a keyword before it is dropped before validation.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from typing import Any

from piigex import Scrubber
from piigex.detectors.base import Detector
from piigex.types import Match

WINDOW = 48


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
        results = self._scan_main(text)
        if self._grouped:
            results = self._merge_grouped(text, results)
        return results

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

    def _scan_main(self, text: str) -> list[Match]:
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
                if (
                    gate is not None
                    and gate.fullmatch(value)
                    and keyword_distance(keyword_regex(det.context), text, start) == float("inf")
                ):
                    continue
                valid = det.validate(value)
                candidates.append((det, dm.end(), value, valid))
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
