from importlib.metadata import PackageNotFoundError, version

from piigex.core import Scrubber, clean, clean_json, scan, scan_json
from piigex.tokens import TokenMap
from piigex.types import Match

__all__ = ["Match", "Scrubber", "TokenMap", "clean", "clean_json", "scan", "scan_json"]

try:
    __version__ = version("piigex")
except PackageNotFoundError:  # pragma: no cover
    __version__ = "0.0.0+unknown"
