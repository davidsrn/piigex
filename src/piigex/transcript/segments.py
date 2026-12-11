from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from piigex._encoding import TranscriptFormatError as TranscriptFormatError

Zone = Literal["conversation", "machine"]
Format = Literal["text", "json", "jsonl"]


@dataclass(frozen=True)
class Segment:
    index: int
    text: str
    zone: Zone
    key_path: tuple[str | int, ...]
    opaque: bool
    structural: bool
