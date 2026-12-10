from __future__ import annotations

import importlib
import pkgutil
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from piigex.detectors.base import Detector

_REGISTRY: dict[str, Detector] = {}

_FEASIBILITY_RANK: dict[str, int] = {"high": 0, "medium": 1, "low": 2}


def register(detector: Detector) -> None:
    _REGISTRY[detector.name] = detector


def get_registry() -> dict[str, Detector]:
    return dict(_REGISTRY)


def _entries(value: list[str] | str | None) -> list[str] | None:
    # A single str is one entry. Matching is case-insensitive.
    if value is None:
        return None
    if isinstance(value, str):
        value = [value]
    return [entry.lower() for entry in value]


def _unknown(label: str, values: list[str] | str | None, known: set[str]) -> str | None:
    if values is None:
        return None
    if isinstance(values, str):
        values = [values]
    bad = sorted({v for v in values if v.lower() not in known}, key=lambda v: (v.lower(), v))
    if not bad:
        return None
    return f"{label}: " + ", ".join(v if v else "''" for v in bad)


def check_selection(
    *,
    detectors: list[str] | str | None = None,
    regions: list[str] | str | None = None,
    exclude: list[str] | str | None = None,
    prefer: list[str] | str | None = None,
) -> None:
    """Raise ValueError naming every entry that is not a known detector name or region code."""
    names = set(_REGISTRY)
    codes = {d.region for d in _REGISTRY.values()}
    problems = [
        _unknown("unknown detector name(s)", detectors, names),
        _unknown("unknown detector name(s) in exclude", exclude, names),
        _unknown("unknown region code(s)", regions, codes),
        _unknown("unknown region code(s) or detector name(s) in prefer", prefer, names | codes),
    ]
    message = "; ".join(p for p in problems if p)
    if message:
        raise ValueError(message)


def check_not_empty(
    active: list[Detector],
    *,
    detectors: list[str] | str | None = None,
    regions: list[str] | str | None = None,
) -> None:
    """Raise ValueError when an explicit region or detector selection leaves nothing active.

    ``detectors=[]`` is an explicit empty set and stays valid.
    """
    if active:
        return
    if detectors is not None:
        if not detectors:
            return
    elif regions is None:
        return
    message = "no detectors selected"
    if detectors is None and "secrets" in (_entries(regions) or []):
        message += "; the secrets detectors are opt-in, name them with detectors=[...]"
    raise ValueError(message)


def get_detectors(
    *,
    names: list[str] | None = None,
    regions: list[str] | None = None,
    min_feasibility: str = "medium",
    exclude: list[str] | None = None,
) -> list[Detector]:
    check_selection(detectors=names, regions=regions, exclude=exclude)
    min_rank = _FEASIBILITY_RANK.get(min_feasibility, 1)
    names = _entries(names)
    regions = _entries(regions)
    exclude = _entries(exclude)
    result: list[Detector] = []

    for name, det in _REGISTRY.items():
        if exclude and name in exclude:
            continue

        if names is not None:
            # Explicit list: include if named, regardless of default_enabled/region/feasibility
            if name not in names:
                continue
        else:
            # Default set: respect default_enabled, region, and feasibility filters
            if not det.default_enabled:
                continue
            if regions is not None and det.region not in regions:
                continue
            if _FEASIBILITY_RANK.get(det.feasibility, 99) > min_rank:
                continue

        result.append(det)

    return result


def _load_all() -> None:
    base = Path(__file__).parent
    for pkg_dir in sorted(base.iterdir()):
        if not pkg_dir.is_dir() or pkg_dir.name.startswith("_"):
            continue
        modules = sorted(
            name
            for _f, name, _p in pkgutil.iter_modules([str(pkg_dir)])
            if not name.startswith("_")
        )
        for mod_name in modules:
            importlib.import_module(f"piigex.detectors.{pkg_dir.name}.{mod_name}")


_load_all()
