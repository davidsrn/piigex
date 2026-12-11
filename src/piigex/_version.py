from __future__ import annotations

from functools import lru_cache
from importlib.metadata import version


def dist_version(name: str, fallback: str) -> str:
    # Installed metadata can be missing or broken; a version string must never raise.
    try:
        return version(name)
    except Exception:
        return fallback


PIIGEX_VERSION = dist_version("piigex", "0.0.0+unknown")


@lru_cache(maxsize=1)
def stdnum_version() -> str:
    return dist_version("python-stdnum", "unknown")


__all__ = ["PIIGEX_VERSION", "dist_version", "stdnum_version"]
