"""Tests for South Africa (za) detectors.

Valid samples are synthetic numbers built with the Luhn check digit and a
real calendar date. Negative samples share the shape but break the check
digit, the date or the citizenship digit.
"""

from __future__ import annotations

import pytest

from piigex import Scrubber

VALID_IDNRS = [
    "8001015009087",
    "9912310123085",
    "0506151234180",
    "800101 5009 087",
    "800101 5009 08 7",
]
INVALID_IDNRS = [
    "8001015009088",  # wrong Luhn check digit
    "8013015009082",  # month 13
    "8001015009285",  # citizenship digit must be 0 or 1
]


@pytest.fixture()
def idnr_scrubber() -> Scrubber:
    return Scrubber(detectors=["za_idnr"])


@pytest.mark.parametrize("v", VALID_IDNRS)
def test_idnr_valid(idnr_scrubber: Scrubber, v: str) -> None:
    matches = idnr_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_IDNRS)
def test_idnr_invalid(idnr_scrubber: Scrubber, bad: str) -> None:
    matches = idnr_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_idnr_embedded(idnr_scrubber: Scrubber) -> None:
    text = "ID number 8001015009087 on the form."
    m = idnr_scrubber.scan(text)[0]
    assert text[m.start : m.end] == "8001015009087"


def test_idnr_not_inside_word_or_number(idnr_scrubber: Scrubber) -> None:
    assert idnr_scrubber.scan("X8001015009087") == []
    assert idnr_scrubber.scan("8001015009087X") == []
    assert idnr_scrubber.scan("18001015009087") == []
    assert idnr_scrubber.scan("+8001015009087") == []
    assert idnr_scrubber.scan("800101 5009 087 1") == []


def test_idnr_normalize() -> None:
    s = Scrubber(detectors=["za_idnr"], stable_tokens=True)
    assert s.clean("8001015009087 / 800101 5009 08 7") == "{{ZA_IDNR_1}} / {{ZA_IDNR_1}}"


def test_idnr_default_label() -> None:
    m = [x for x in Scrubber().scan("ID 8001015009087") if x.valid]
    assert [x.name for x in m] == ["za_idnr"]
