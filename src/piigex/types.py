from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Match:
    """One detector hit: its span and value, whether it validated, and its JSON path.

    ``path`` is set by ``scan_json`` only; it is empty for ``scan``.
    """

    name: str
    token: str
    start: int
    end: int
    value: str
    valid: bool
    path: str = ""
