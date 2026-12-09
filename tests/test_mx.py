"""Tests for Mexico (mx) detectors.

Valid samples are synthetic codes built with the stdnum check-digit
algorithm. Negative samples share the shape but break the check digit, the
date, or another structural rule.
"""

from __future__ import annotations

import pytest

from piigex import Scrubber

# ---------------------------------------------------------------------------
# MX_CURP
# ---------------------------------------------------------------------------

VALID_CURPS = ["ABCD800101HDFRRN06", "XYZW991231MJCLPZ08", "ABCD050615HNLRRNA6"]
INVALID_CURPS = [
    "ABCD800101HDFRRN07",  # wrong check digit
    "ABCD801301HDFRRN02",  # month 13
    "ABCD800101HXXRRN06",  # unknown state code
    "PUTO800101HDFRRN06",  # blocked name prefix
]


@pytest.fixture()
def curp_scrubber() -> Scrubber:
    return Scrubber(detectors=["mx_curp"])


@pytest.mark.parametrize("v", VALID_CURPS)
def test_curp_valid(curp_scrubber: Scrubber, v: str) -> None:
    matches = curp_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_CURPS)
def test_curp_invalid(curp_scrubber: Scrubber, bad: str) -> None:
    matches = curp_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_curp_embedded(curp_scrubber: Scrubber) -> None:
    text = "Su CURP es ABCD800101HDFRRN06, gracias."
    m = curp_scrubber.scan(text)[0]
    assert text[m.start : m.end] == "ABCD800101HDFRRN06"


def test_curp_not_inside_word(curp_scrubber: Scrubber) -> None:
    assert curp_scrubber.scan("XABCD800101HDFRRN06") == []
    assert curp_scrubber.scan("ABCD800101HDFRRN061") == []


def test_curp_default_label_beats_rfc_prefix() -> None:
    # The first 13 characters of a CURP have the RFC shape; the longer CURP wins.
    m = [x for x in Scrubber().scan("ABCD800101HDFRRN06") if x.valid]
    assert [(x.name, x.start, x.end) for x in m] == [("mx_curp", 0, 18)]


# ---------------------------------------------------------------------------
# MX_RFC
# ---------------------------------------------------------------------------

VALID_RFCS = [
    "ABCD800101AB2",  # person
    "XYZW991231K92",
    "ABC800101A11",  # company
    "WXY050615B2A",
    "ABCD-800101-AB2",
    "ABCD 800101 AB2",
]
INVALID_RFCS = [
    "ABCD800101AB3",  # wrong check digit
    "ABCD801301AB5",  # month 13
    "ABC800101A12",
]


@pytest.fixture()
def rfc_scrubber() -> Scrubber:
    return Scrubber(detectors=["mx_rfc"])


@pytest.mark.parametrize("v", VALID_RFCS)
def test_rfc_valid(rfc_scrubber: Scrubber, v: str) -> None:
    matches = rfc_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_RFCS)
def test_rfc_invalid(rfc_scrubber: Scrubber, bad: str) -> None:
    matches = rfc_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_rfc_without_homoclave_not_matched(rfc_scrubber: Scrubber) -> None:
    assert rfc_scrubber.scan("ABCD800101") == []


def test_rfc_embedded(rfc_scrubber: Scrubber) -> None:
    text = "Factura a RFC ABC800101A11 con fecha de hoy."
    m = rfc_scrubber.scan(text)[0]
    assert text[m.start : m.end] == "ABC800101A11"


def test_rfc_not_inside_word(rfc_scrubber: Scrubber) -> None:
    assert rfc_scrubber.scan("XABC800101A11Z") == []
    assert rfc_scrubber.scan("abcd800101ab2") == []


def test_rfc_normalize() -> None:
    s = Scrubber(detectors=["mx_rfc"], stable_tokens=True)
    assert s.clean("ABCD-800101-AB2 / ABCD800101AB2") == "{{MX_RFC_1}} / {{MX_RFC_1}}"
