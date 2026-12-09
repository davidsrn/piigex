from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

Zone = Literal["conversation", "machine"]
Format = Literal["text", "json", "jsonl"]


class TranscriptFormatError(ValueError):
    pass


@dataclass(frozen=True)
class Segment:
    index: int
    text: str
    zone: Zone
    key_path: tuple[str | int, ...]
    opaque: bool
    structural: bool
