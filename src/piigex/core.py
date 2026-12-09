from __future__ import annotations

import dataclasses
import re
import threading
from bisect import bisect_left, bisect_right
from typing import Any

from piigex.detectors import get_detectors
from piigex.detectors.base import Detector
from piigex.tokens import TokenMap
from piigex.types import Match

_SAFE_FLAGS = re.ASCII


def _format_key(k: object) -> str:
    sk = str(k)
    if any(c in sk for c in ".[]"):
        return f'["{sk}"]'
    return sk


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
    ) -> None:
        self._validate = validate
        self._stable_tokens = stable_tokens
        self._token_format = token_format
        self._persistent_token_map = token_map

        self._detectors: list[Detector] = get_detectors(
            names=detectors,
            regions=regions,
            min_feasibility=min_feasibility,
            exclude=exclude,
        )
        self._det_by_name: dict[str, Detector] = {d.name: d for d in self._detectors}
        self._prefer_rank: dict[str, int] = {}
        if prefer:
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

        if self._main:
            parts = [f"(?P<{d.name}>{d.pattern.pattern})" for d in self._main]
            combined_flags = _SAFE_FLAGS
            self._pattern: re.Pattern[str] = re.compile("|".join(parts), combined_flags)
        else:
            self._pattern = re.compile(r"(?!)")  # never matches

    def scan(self, text: str) -> list[Match]:
        results = self._scan_main(text)
        if self._grouped:
            results = self._merge_grouped(text, results)
        return results

    def _strong(self, m: Match) -> bool:
        # A match that clean() would redact.
        return m.valid or not self._validate

    def _grouped_candidates(self, text: str) -> list[Match]:
        out: list[Match] = []
        for det in self._grouped:
            g = str(det.value_group)
            pos = 0
            while True:
                dm = det.pattern.search(text, pos)
                if dm is None:
                    break
                nxt = dm.end() if dm.end() > dm.start() else dm.start() + 1
                value = dm.group(g)
                if value is None:
                    pos = nxt
                    continue
                s, e = dm.span(g)
                valid = det.validate(value)
                out.append(Match(det.name, det.token, s, e, value, valid))
                # A rejected value is searched again, so a credential nested in it
                # (TOKEN="{password=...}") is still found.
                pos = nxt if valid or s <= dm.start() else s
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
            candidates: list[tuple[Detector, int, str, bool]] = []
            for det in self._main:
                dm = det.pattern.match(text, start)
                if dm is None:
                    continue
                value = dm.group(0)
                valid = det.validate(value)
                candidates.append((det, dm.end(), value, valid))
            if not candidates:  # pragma: no cover
                # Defensive: the combined regex matched here, so at least one
                # detector pattern must also match. Guard against infinite loop.
                pos = start + 1
                continue
            if self._validate:
                valid_candidates = [c for c in candidates if c[3]]
                if valid_candidates:
                    candidates = valid_candidates
            best = max(candidates, key=lambda c: c[1])
            if self._prefer_rank:
                best = self._pick_preferred(candidates, best[1])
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
                # An invalid candidate must not hide a valid one that starts
                # inside it, so keep scanning from the next character.
                invalid.append(match)
                pos = start + 1
                continue
            results.append(match)
            pos = end if end > start else start + 1
        if invalid:
            results = _merge_invalid(results, invalid)
        return results

    def _pick_preferred(
        self, candidates: list[tuple[Detector, int, str, bool]], end: int
    ) -> tuple[Detector, int, str, bool]:
        # Only candidates tied on the longest end compete; min() keeps registry
        # order among equal ranks, so prefer never lets a shorter match win.
        longest = [c for c in candidates if c[1] == end]
        return min(longest, key=lambda c: self._prefer_rank[c[0].name])

    def clean(self, text: str, *, token_map: TokenMap | None = None) -> str:
        # Explicit if/else (not a ternary) because operator precedence makes the
        # ternary form misread; this version was a deliberate fix for that.
        if self._stable_tokens:  # noqa: SIM108
            tm = token_map or self._persistent_token_map or TokenMap()
        else:
            tm = None

        matches = self.scan(text)
        if self._validate:
            matches = [m for m in matches if m.valid]

        parts: list[str] = []
        pos = 0
        for m in matches:
            parts.append(text[pos : m.start])
            parts.append(self._render(m, tm))
            pos = m.end
        parts.append(text[pos:])
        return "".join(parts)

    def _render(self, m: Match, tm: TokenMap | None) -> str:
        if tm is not None:
            det = self._det_by_name[m.name]
            normalized = det.normalize(m.value)
            idx = tm.get(m.name, normalized)
            effective = f"{m.token}_{idx}"
        else:
            effective = m.token
        return self._token_format.replace("{name}", effective)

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
            valid = det.validate_keyed(value)
        else:
            return None
        if not det.match_key(key):
            return None
        m = Match(det.name, det.token, 0, len(raw), raw, valid)
        return m if self._strong(m) else None

    def clean_json(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.clean(obj)
        if isinstance(obj, dict):
            return {k: self._clean_json_item(k, v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.clean_json(v) for v in obj]
        if isinstance(obj, tuple):
            return tuple(self.clean_json(v) for v in obj)
        return obj

    def _clean_json_item(self, key: object, value: Any) -> Any:
        if self._keyed_list(key, value):
            items = [self._clean_json_item(key, v) for v in value]
            return items if isinstance(value, list) else tuple(items)
        m = self._json_secret(key, value)
        if m is None:
            return self.clean_json(value)
        if self._stable_tokens:  # noqa: SIM108
            tm = self._persistent_token_map or TokenMap()
        else:
            tm = None
        return self._render(m, tm)

    def scan_json(self, obj: Any) -> list[Match]:
        results: list[Match] = []
        self._scan_json_walk(obj, "", results)
        return results

    def _scan_json_walk(self, obj: Any, path: str, results: list[Match]) -> None:
        if isinstance(obj, str):
            for m in self.scan(obj):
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
                self._scan_json_walk(v, child, results)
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
        self._scan_json_walk(value, path, results)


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
    return _get_default().scan(text)


def clean(text: str) -> str:
    return _get_default().clean(text)


def clean_json(obj: Any) -> Any:
    return _get_default().clean_json(obj)


def scan_json(obj: Any) -> list[Match]:
    return _get_default().scan_json(obj)
