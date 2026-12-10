"""Detect and redact structured PII with regex and checksum validation."""

from importlib.metadata import PackageNotFoundError, version
from typing import TYPE_CHECKING, Any

from piigex._valuemap import restore
from piigex.core import Scrubber, clean, clean_json, scan, scan_json
from piigex.tokens import TokenMap
from piigex.types import Match

if TYPE_CHECKING:
    from piigex.transcript.redactor import TranscriptRedactor, TranscriptResult

__all__ = [
    "Match",
    "Scrubber",
    "TokenMap",
    "TranscriptRedactor",
    "TranscriptResult",
    "clean",
    "clean_json",
    "restore",
    "scan",
    "scan_json",
]

# The transcript feature loads its word lists on first use, so `import piigex`
# stays as fast as before for callers that only scrub.
_LAZY = frozenset({"TranscriptRedactor", "TranscriptResult"})


def __getattr__(name: str) -> Any:
    if name in _LAZY:
        from piigex.transcript import redactor

        value = getattr(redactor, name)
        globals()[name] = value
        return value
    raise AttributeError(f"module 'piigex' has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | _LAZY)


try:
    __version__ = version("piigex")
except PackageNotFoundError:  # pragma: no cover
    __version__ = "0.0.0+unknown"
