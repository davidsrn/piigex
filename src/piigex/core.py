from __future__ import annotations

import dataclasses
import re
import threading
from typing import Any

from piigex.detectors import get_detectors
from piigex.detectors.base import Detector
from piigex.detectors.secrets._keys import is_secret_key
from piigex.tokens import TokenMap
from piigex.types import Match

_SAFE_FLAGS = re.ASCII
_ASSIGNMENT = "secrets_assignment"


def _format_key(k: object) -> str:
    sk = str(k)
    if any(c in sk for c in ".[]"):
        return f'["{sk}"]'
    return sk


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

    def _merge_grouped(self, text: str, main: list[Match]) -> list[Match]:
        # Main-scan matches keep their label on overlap. A redactable value_group
        # match still wins when it covers every redactable match it overlaps with
        # room to spare (so no part of the value is left visible), or on an
        # identical span when prefer ranks it higher. Overlapping matches that
        # clean() would skip anyway never block it.
        kept = list(main)
        for det in self._grouped:
            g = str(det.value_group)
            for dm in det.pattern.finditer(text):
                value = dm.group(g)
                if value is None:
                    continue
                s, e = dm.span(g)
                cand = Match(det.name, det.token, s, e, value, det.validate(value))
                overlap = [m for m in kept if m.start < e and s < m.end]
                if not self._grouped_wins(cand, overlap):
                    continue
                kept = [m for m in kept if not any(m is o for o in overlap)]
                kept.append(cand)
        return sorted(kept, key=lambda m: m.start)

    def _grouped_wins(self, cand: Match, overlap: list[Match]) -> bool:
        if not overlap:
            return True
        if not self._strong(cand):
            return False
        blockers = [m for m in overlap if self._strong(m)]
        if any(b.start < cand.start or b.end > cand.end for b in blockers):
            return False
        same = [b for b in blockers if (b.start, b.end) == (cand.start, cand.end)]
        if not same:
            return True
        rank = self._prefer_rank
        return bool(rank) and rank[cand.name] < rank[same[0].name]

    def _scan_main(self, text: str) -> list[Match]:
        results: list[Match] = []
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
            results.append(
                Match(
                    name=det.name,
                    token=det.token,
                    start=start,
                    end=end,
                    value=value,
                    valid=valid,
                )
            )
            pos = end if end > start else start + 1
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

    def _json_secret(self, key: object, value: object) -> Match | None:
        # Key-aware JSON: a string under a credential-named key is an assignment
        # value as a whole, validated with the same placeholder rules.
        det = self._det_by_name.get(_ASSIGNMENT)
        if det is None or not isinstance(key, str) or not isinstance(value, str):
            return None
        if len(value) < 4 or not is_secret_key(key):
            return None
        m = Match(det.name, det.token, 0, len(value), value, det.validate(value))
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
                secret = self._json_secret(k, v)
                if secret is not None:
                    results.append(dataclasses.replace(secret, path=child))
                    continue
                self._scan_json_walk(v, child, results)
            return
        if isinstance(obj, (list, tuple)):
            for i, v in enumerate(obj):
                child = f"{path}[{i}]"
                self._scan_json_walk(v, child, results)
            return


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
