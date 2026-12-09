"""Tests for South Korea (kr) detectors.

Valid samples are synthetic numbers built with the stdnum check-digit
algorithm and a real past date. Negative samples share the shape but break
the check digit, the date or the place-of-birth range.
"""

from __future__ import annotations

import pytest

from piigex import Scrubber

VALID_RRNS = ["800101-1234560", "991231-2234561", "050615-3123453"]
INVALID_RRNS = [
    "800101-1234567",  # wrong check digit
    "801301-1234567",  # month 13
    "800101-1971238",  # place of birth above 96
]


@pytest.fixture()
def rrn_scrubber() -> Scrubber:
    return Scrubber(detectors=["kr_rrn"])


@pytest.mark.parametrize("v", VALID_RRNS)
def test_rrn_valid(rrn_scrubber: Scrubber, v: str) -> None:
    matches = rrn_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_RRNS)
def test_rrn_invalid(rrn_scrubber: Scrubber, bad: str) -> None:
    matches = rrn_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_rrn_compact_not_matched(rrn_scrubber: Scrubber) -> None:
    # The bare 13-digit form is shared with ro_cnp, si_emso and za_idnr.
    assert rrn_scrubber.scan("8001011234560") == []


def test_rrn_embedded(rrn_scrubber: Scrubber) -> None:
    text = "RRN 800101-1234560 on file."
    m = rrn_scrubber.scan(text)[0]
    assert text[m.start : m.end] == "800101-1234560"


def test_rrn_not_inside_word_or_number(rrn_scrubber: Scrubber) -> None:
    assert rrn_scrubber.scan("X800101-1234560") == []
    assert rrn_scrubber.scan("800101-1234560X") == []
    assert rrn_scrubber.scan("1800101-1234560") == []
    assert rrn_scrubber.scan("9-800101-1234560") == []
    assert rrn_scrubber.scan("800101-12345601") == []


def test_rrn_followed_by_dash_digits_still_redacted(rrn_scrubber: Scrubber) -> None:
    assert rrn_scrubber.clean("800101-1234560-1") == "{{KR_RRN}}-1"


def test_rrn_normalize() -> None:
    s = Scrubber(detectors=["kr_rrn"], stable_tokens=True)
    assert s.clean("800101-1234560 and 800101-1234560") == "{{KR_RRN_1}} and {{KR_RRN_1}}"


def test_rrn_default_label() -> None:
    m = [x for x in Scrubber().scan("RRN 800101-1234560") if x.valid]
    assert [x.name for x in m] == ["kr_rrn"]
