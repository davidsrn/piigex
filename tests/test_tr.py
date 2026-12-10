"""Tests for Turkey (tr) detectors.

Valid samples are synthetic numbers built with the two T.C. Kimlik check
digits. Negative samples share the shape but break a check digit or start
with zero.
"""

from __future__ import annotations

import pytest

from piigex import Scrubber

VALID_TCKS = ["10000000146", "12345678950", "98765432150", "55555555550"]
INVALID_TCKS = ["10000000147", "12345678960", "98765432151"]


@pytest.fixture()
def tck_scrubber() -> Scrubber:
    return Scrubber(detectors=["tr_tckimlik"])


@pytest.mark.parametrize("v", VALID_TCKS)
def test_tck_valid(tck_scrubber: Scrubber, v: str) -> None:
    matches = tck_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_TCKS)
def test_tck_invalid(tck_scrubber: Scrubber, bad: str) -> None:
    matches = tck_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_tck_leading_zero_not_matched(tck_scrubber: Scrubber) -> None:
    assert tck_scrubber.scan("01234567890") == []


def test_tck_embedded(tck_scrubber: Scrubber) -> None:
    text = "TC Kimlik No 10000000146, Ankara."
    m = tck_scrubber.scan(text)[0]
    assert text[m.start : m.end] == "10000000146"


def test_tck_not_inside_word_or_number(tck_scrubber: Scrubber) -> None:
    assert tck_scrubber.scan("X10000000146") == []
    assert tck_scrubber.scan("10000000146X") == []
    assert tck_scrubber.scan("110000000146") == []


def test_tck_not_e164_phone(tck_scrubber: Scrubber) -> None:
    # 31612345678 passes both checks, but after a plus sign it is a phone number.
    assert tck_scrubber.scan("31612345678")[0].valid
    assert tck_scrubber.scan("+31612345678") == []


def test_tck_default_label() -> None:
    m = [x for x in Scrubber().scan("TCKN 10000000146") if x.valid]
    assert [x.name for x in m] == ["tr_tckimlik"]


def test_tck_shared_value_prefer() -> None:
    # 10000000528 is also a valid hr_oib; hr sorts first unless tr is preferred
    # or a tr_tckimlik keyword comes before the value.
    text = "value 10000000528"
    assert [m.name for m in Scrubber().scan(text) if m.valid] == ["hr_oib"]
    assert [m.name for m in Scrubber(prefer=["tr"]).scan(text) if m.valid] == ["tr_tckimlik"]
    keyed = "TCKN 10000000528"
    assert [m.name for m in Scrubber().scan(keyed) if m.valid] == ["tr_tckimlik"]
