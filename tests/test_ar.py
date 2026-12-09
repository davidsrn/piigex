"""Tests for Argentina (ar) detectors.

Valid samples are synthetic numbers built with the stdnum check-digit
algorithm. Negative samples share the shape but break the check digit or use
an unassigned type prefix.
"""

from __future__ import annotations

import pytest

from piigex import Scrubber

VALID_CUITS = ["20-12345678-6", "27-87654321-9", "30-71234567-1", "23-12345678-5"]
INVALID_CUITS = ["20-12345678-7", "30-71234567-2"]


@pytest.fixture()
def cuit_scrubber() -> Scrubber:
    return Scrubber(detectors=["ar_cuit"])


@pytest.mark.parametrize("v", VALID_CUITS)
def test_cuit_valid(cuit_scrubber: Scrubber, v: str) -> None:
    matches = cuit_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_CUITS)
def test_cuit_invalid(cuit_scrubber: Scrubber, bad: str) -> None:
    matches = cuit_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_cuit_unknown_prefix_not_matched(cuit_scrubber: Scrubber) -> None:
    assert cuit_scrubber.scan("10-12345678-0") == []


def test_cuit_compact_not_matched(cuit_scrubber: Scrubber) -> None:
    # The bare 11-digit form is shared with pl_pesel, hr_oib and others.
    assert cuit_scrubber.scan("20123456786") == []


def test_cuit_embedded(cuit_scrubber: Scrubber) -> None:
    text = "Emisor CUIT 30-71234567-1, Buenos Aires."
    m = cuit_scrubber.scan(text)[0]
    assert text[m.start : m.end] == "30-71234567-1"


def test_cuit_not_inside_word_or_number(cuit_scrubber: Scrubber) -> None:
    assert cuit_scrubber.scan("X20-12345678-6") == []
    assert cuit_scrubber.scan("20-12345678-6X") == []
    assert cuit_scrubber.scan("120-12345678-6") == []
    assert cuit_scrubber.scan("20-12345678-61") == []


def test_cuit_normalize() -> None:
    s = Scrubber(detectors=["ar_cuit"], stable_tokens=True)
    assert s.clean("20-12345678-6 y 20-12345678-6") == "{{AR_CUIT_1}} y {{AR_CUIT_1}}"


def test_cuit_default_label() -> None:
    m = [x for x in Scrubber().scan("CUIT 20-12345678-6") if x.valid]
    assert [x.name for x in m] == ["ar_cuit"]
