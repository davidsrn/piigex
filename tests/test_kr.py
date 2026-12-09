"""Tests for South Korea (kr) detectors.

Valid samples are synthetic numbers built with the stdnum check-digit
algorithm and a real past date. Negative samples share the shape but break
the check digit, the date or the place-of-birth range. Numbers issued since
October 2020 have random back digits; the POST_2020 samples fail the stdnum
check and are accepted on the birth-date rule alone.
"""

from __future__ import annotations

import pytest
from stdnum.kr import rrn as stdnum_rrn

from piigex import Scrubber, TokenMap
from piigex.detectors import get_registry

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
    det = get_registry()["kr_rrn"]
    assert det.normalize("800101-1234560") == det.normalize("8001011234560")
    tm = TokenMap()
    assert tm.get("kr_rrn", det.normalize("8001011234560")) == 1
    s = Scrubber(detectors=["kr_rrn"], stable_tokens=True)
    out = s.clean("800101-1234560 and 991231-2234561", token_map=tm)
    assert out == "{{KR_RRN_1}} and {{KR_RRN_2}}"


def test_rrn_future_date_rejected(rrn_scrubber: Scrubber) -> None:
    assert stdnum_rrn.is_valid("301231-3123451")
    matches = rrn_scrubber.scan("301231-3123451")
    assert len(matches) == 1 and not matches[0].valid


POST_2020_RRNS = ["201015-3123458", "201015-4123458", "211130-7123458", "220228-8123458"]
NOT_POST_2020_RRNS = [
    "190501-3123458",  # born before October 2020
    "200930-3123458",  # one day before the cut-over
    "991231-3123458",  # born in the future
    "201015-1123458",  # sex digit for a 1900s birth
    "201015-5123458",  # sex digit for a 1900s foreign resident
    "210229-3123458",  # no such date
]


@pytest.mark.parametrize("v", POST_2020_RRNS)
def test_rrn_post_2020_bad_check_accepted(rrn_scrubber: Scrubber, v: str) -> None:
    assert not stdnum_rrn.is_valid(v)
    matches = rrn_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", NOT_POST_2020_RRNS)
def test_rrn_post_2020_rule_rejects(rrn_scrubber: Scrubber, bad: str) -> None:
    assert not stdnum_rrn.is_valid(bad)
    matches = rrn_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_rrn_post_2020_compact_stays_strict() -> None:
    det = get_registry()["kr_rrn"]
    assert det.validate("201015-3123458")
    assert not det.validate("2010153123458")


def test_rrn_post_2020_default_scrubber() -> None:
    assert Scrubber().clean("RRN 201015-3123456") == "RRN {{KR_RRN}}"


def test_rrn_default_label() -> None:
    m = [x for x in Scrubber().scan("RRN 800101-1234560") if x.valid]
    assert [x.name for x in m] == ["kr_rrn"]
