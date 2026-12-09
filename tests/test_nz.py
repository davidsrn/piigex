"""Tests for New Zealand (nz) detectors.

Valid samples are stdnum doctest values or synthetic numbers built with the
same check-digit algorithm. Negative samples share the shape but break the
check digit or the issued range.
"""

from __future__ import annotations

import pytest

from piigex import Scrubber
from piigex.detectors import get_detectors

VALID_IRDS = [
    "49-091-850",  # stdnum doctest
    "49-098-576",  # stdnum doctest
    "049-098-576",  # leading zero, nine-digit written form
    "123-456-785",
    "12-345-674",
]
INVALID_IRDS = [
    "136-410-133",  # check digit wrong (stdnum doctest)
    "49-091-851",
    "010-000-000",  # below the issued range 10,000,001 to 149,999,999
]


@pytest.fixture()
def ird_scrubber() -> Scrubber:
    return Scrubber(detectors=["nz_ird"])


@pytest.mark.parametrize("v", VALID_IRDS)
def test_ird_valid(ird_scrubber: Scrubber, v: str) -> None:
    matches = ird_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_IRDS)
def test_ird_invalid(ird_scrubber: Scrubber, bad: str) -> None:
    matches = ird_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_ird_above_range_not_matched(ird_scrubber: Scrubber) -> None:
    assert ird_scrubber.scan("150-000-001") == []


def test_ird_compact_not_matched(ird_scrubber: Scrubber) -> None:
    # Bare 8- and 9-digit forms are shared with dk_cvr, fr_siren, us_ssn and
    # others, so only the hyphenated form is matched.
    assert ird_scrubber.scan("49091850") == []
    assert ird_scrubber.scan("123456785") == []


def test_ird_embedded(ird_scrubber: Scrubber) -> None:
    text = "IRD number 49-091-850 for the 2025 return."
    m = ird_scrubber.scan(text)[0]
    assert text[m.start : m.end] == "49-091-850"


def test_ird_not_inside_word(ird_scrubber: Scrubber) -> None:
    assert ird_scrubber.scan("X49-091-850") == []
    assert ird_scrubber.scan("49-091-850X") == []
    assert ird_scrubber.scan("1-49-091-850") == []
    assert ird_scrubber.scan("49-091-850-1") == []


def test_ird_normalize() -> None:
    s = Scrubber(detectors=["nz_ird"], stable_tokens=True)
    assert s.clean("49-091-850") == "{{NZ_IRD_1}}"


@pytest.mark.parametrize("v", ["49-091-850", "123-456-785"])
def test_ird_default_label(v: str) -> None:
    m = [x for x in Scrubber().scan(v) if x.valid]
    assert [x.name for x in m] == ["nz_ird"]


def test_ird_not_confused_with_ssn() -> None:
    assert Scrubber(detectors=["nz_ird"]).scan("123-45-6789") == []


def test_ird_default_on() -> None:
    assert {d.name for d in get_detectors(regions=["nz"])} == {"nz_ird"}


def test_ird_leading_zero_shares_token() -> None:
    s = Scrubber(detectors=["nz_ird"], stable_tokens=True)
    assert s.clean("49-098-576 / 049-098-576") == "{{NZ_IRD_1}} / {{NZ_IRD_1}}"
