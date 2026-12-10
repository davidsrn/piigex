from __future__ import annotations

import importlib
import pkgutil
from collections.abc import Iterable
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


class SelectionError(ValueError):
    """A detector selection with unknown entries, or one that leaves detectors out.

    ``str()`` gives the message in Python terms; ``cli`` gives it in command-line terms.
    """

    def __init__(self, message: str, cli: str | None = None) -> None:
        super().__init__(message)
        self.cli = message if cli is None else cli


def as_list(value: Iterable[str] | str | None, option: str) -> list[str] | None:
    """Return ``value`` as a new list, read once. A single str is one entry; None stays None."""
    if value is None:
        return None
    items = [value] if isinstance(value, str) else list(value)
    for item in items:
        if not isinstance(item, str):
            raise TypeError(f"{option} entries must be str, not {type(item).__name__}")
    return items


def _lower(values: list[str] | None) -> list[str] | None:
    return None if values is None else [v.lower() for v in values]


def _sorted_unique(values: Iterable[str]) -> list[str]:
    return sorted(set(values), key=lambda v: (v.lower(), v))


def _unknown(values: list[str] | None, known: set[str]) -> str | None:
    if values is None:
        return None
    bad = _sorted_unique(v for v in values if v.lower() not in known)
    return ", ".join(map(repr, bad)) if bad else None


def check_selection(
    *,
    detectors: list[str] | None = None,
    regions: list[str] | None = None,
    exclude: list[str] | None = None,
    prefer: list[str] | None = None,
) -> None:
    """Raise SelectionError naming every entry that is not a known detector name or region code.

    ``detectors`` and ``exclude`` take detector names, ``regions`` region codes and
    ``prefer`` either. Case does not matter.
    """
    names = set(_REGISTRY)
    codes = {d.region for d in _REGISTRY.values()}
    checks = [
        ("unknown detector name(s)", "unknown detector name(s)", detectors, names),
        (
            "unknown detector name(s) in exclude",
            "unknown detector name(s) in --exclude",
            exclude,
            names,
        ),
        ("unknown region code(s)", "unknown region code(s)", regions, codes),
        (
            "unknown region code(s) or detector name(s) in prefer",
            "unknown region code(s) or detector name(s) in --prefer",
            prefer,
            names | codes,
        ),
    ]
    api: list[str] = []
    cli: list[str] = []
    for api_label, cli_label, values, known in checks:
        bad = _unknown(values, known)
        if bad:
            api.append(f"{api_label}: {bad}")
            cli.append(f"{cli_label}: {bad}")
    if api:
        raise SelectionError("; ".join(api), "; ".join(cli))


def check_active(
    active: list[Detector],
    *,
    detectors: list[str] | None = None,
    regions: list[str] | None = None,
    covered: Iterable[str] = (),
    problems: tuple[list[str], list[str]] | None = None,
) -> None:
    """Raise SelectionError when an explicit selection selects less than it names.

    With ``regions`` (and no ``detectors``), every region whose detectors are all
    opt-in is named, unless it is in ``covered``. A selection that leaves no detector
    raises too. ``detectors=[]`` is an explicit empty set and stays valid.
    ``problems`` holds earlier messages (Python terms, CLI terms) to report first.
    """
    api, cli = (list(problems[0]), list(problems[1])) if problems else ([], [])
    if detectors is None and regions is not None:
        skip = {c.lower() for c in covered}
        opt_in: list[str] = []
        for code in _sorted_unique(regions):
            if code.lower() in skip:
                continue
            dets = [d for d in _REGISTRY.values() if d.region == code.lower()]
            if dets and not any(d.default_enabled for d in dets):
                opt_in.append(f"{code!r} ({', '.join(d.name for d in dets)})")
        if opt_in:
            listed = ", ".join(opt_in)
            api.append(
                f"region(s) with only opt-in detectors: {listed}; name them with detectors=[...]"
            )
            cli.append(
                f"region(s) with only opt-in detectors: {listed}; name them with --detectors ..."
            )
    if (
        not api
        and not active
        and (bool(detectors) if detectors is not None else regions is not None)
    ):
        api.append("no detectors selected")
        cli.append("no detectors selected")
    if api:
        raise SelectionError("; ".join(api), "; ".join(cli))


def get_detectors(
    *,
    names: Iterable[str] | None = None,
    regions: Iterable[str] | None = None,
    min_feasibility: str = "medium",
    exclude: Iterable[str] | None = None,
) -> list[Detector]:
    name_list = as_list(names, "names")
    region_list = as_list(regions, "regions")
    exclude_list = as_list(exclude, "exclude")
    check_selection(detectors=name_list, regions=region_list, exclude=exclude_list)
    level = min_feasibility.lower() if isinstance(min_feasibility, str) else min_feasibility
    if level not in _FEASIBILITY_RANK:
        raise SelectionError(
            f"unknown min_feasibility {min_feasibility!r}: use 'high', 'medium' or 'low'"
        )
    min_rank = _FEASIBILITY_RANK[level]
    wanted = _lower(name_list)
    codes = _lower(region_list)
    dropped = set(_lower(exclude_list) or ())
    result: list[Detector] = []

    for name, det in _REGISTRY.items():
        if name in dropped:
            continue

        if wanted is not None:
            # Explicit list: include if named, regardless of default_enabled/region/feasibility
            if name not in wanted:
                continue
        else:
            # Default set: respect default_enabled, region, and feasibility filters
            if not det.default_enabled:
                continue
            if codes is not None and det.region not in codes:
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
