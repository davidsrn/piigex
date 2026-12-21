from __future__ import annotations

from typing import Any

from piigex._valuemap import MAP_WARNING
from piigex._version import PIIGEX_VERSION


class TokenMap:
    """Cross-call map from (detector name, normalized value) to a stable token index.

    Pass the same TokenMap to several ``clean()`` calls to share the numbering, and
    call ``to_map()`` for the map that ``restore`` reads.
    """

    def __init__(self) -> None:
        self._counters: dict[str, int] = {}
        self._seen: dict[tuple[str, str], int] = {}
        self._values: dict[str, tuple[str, str, str]] = {}
        # Numbers, as written, of the token literals seen in the inputs.
        self._reserved: dict[str, set[str]] = {}

    def get(self, detector_name: str, normalized: str) -> int:
        key = (detector_name, normalized)
        if key not in self._seen:
            count = self._counters.get(detector_name, 0) + 1
            reserved = self._reserved.get(detector_name)
            while reserved and str(count) in reserved:
                count += 1
            self._counters[detector_name] = count
            self._seen[key] = count
        return self._seen[key]

    def _reserve(self, detector_name: str, number: str) -> None:
        # get() skips this number. It stays a string: a literal may have more digits
        # than int() takes.
        self._reserved.setdefault(detector_name, set()).add(number)

    def _record(self, token: str, detector_name: str, normalized: str, value: str) -> None:
        held = self._values.get(token)
        if held is None:
            self._values[token] = (detector_name, normalized, value)
            return
        if held[0] != detector_name or held[1] != normalized:
            # Never name the value: the message may end up in a log.
            names = (
                repr(detector_name)
                if held[0] == detector_name
                else f"{held[0]!r} and {detector_name!r}"
            )
            raise ValueError(
                f"two different values of {names} got the same token, so the map "
                "could not restore them; use a longer Hash length or distinct token names"
            )

    def to_map(self) -> dict[str, Any]:
        tokens = {
            tok: {"kind": name, "value": value}
            for tok, (name, _normalized, value) in sorted(self._values.items())
        }
        return {
            "piigex_map": 1,
            "piigex_version": PIIGEX_VERSION,
            "warning": MAP_WARNING,
            "tokens": tokens,
        }

    def reset(self) -> None:
        self._counters.clear()
        self._seen.clear()
        self._values.clear()
        self._reserved.clear()
