"""Tests for China (cn) detectors.

Valid samples are synthetic numbers built with the ISO 7064 mod 11-2 check
character, a real date and a county code from the stdnum location table.
Negative samples share the shape but break one of those rules.
"""

from __future__ import annotations

import pytest

from piigex import Scrubber

VALID_RICS = [
    "110101198001011232",
    "440305199912314565",
    "310104200506157890",
    "11010119800101103X",
]
INVALID_RICS = [
    "110101198001011233",  # wrong check character
    "11010119801301123X",  # month 13
    "999999198001011233",  # unknown county code
    "119999199001011234",  # province code without a county entry
]


@pytest.fixture()
def ric_scrubber() -> Scrubber:
    return Scrubber(detectors=["cn_ric"])


@pytest.mark.parametrize("v", VALID_RICS)
def test_ric_valid(ric_scrubber: Scrubber, v: str) -> None:
    matches = ric_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_RICS)
def test_ric_invalid(ric_scrubber: Scrubber, bad: str) -> None:
    matches = ric_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_ric_embedded(ric_scrubber: Scrubber) -> None:
    text = "Resident ID 110101198001011232 verified."
    m = ric_scrubber.scan(text)[0]
    assert text[m.start : m.end] == "110101198001011232"


def test_ric_not_inside_word_or_number(ric_scrubber: Scrubber) -> None:
    assert ric_scrubber.scan("X110101198001011232") == []
    assert ric_scrubber.scan("110101198001011232X") == []
    assert ric_scrubber.scan("1110101198001011232") == []
    assert ric_scrubber.scan("+110101198001011232") == []


def test_ric_normalize() -> None:
    s = Scrubber(detectors=["cn_ric"], stable_tokens=True)
    assert s.clean("11010119800101103x / 11010119800101103X") == "{{CN_RIC_1}} / {{CN_RIC_1}}"


def test_ric_default_label() -> None:
    m = [x for x in Scrubber().scan("ID 110101198001011232") if x.valid]
    assert [x.name for x in m] == ["cn_ric"]
