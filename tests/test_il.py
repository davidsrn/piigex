"""Tests for Israel (il) detectors.

il_idnr is opt-in: nine bare digits with a Luhn check collide with many
existing detectors. Valid samples are synthetic numbers built with the Luhn
check digit.
"""

from __future__ import annotations

import pytest

from piigex import Scrubber
from piigex.detectors import get_detectors

VALID_IDNRS = ["123456782", "876543216", "012345674", "12345678-2"]
INVALID_IDNRS = ["123456783", "876543210", "000000000"]


@pytest.fixture()
def idnr_scrubber() -> Scrubber:
    return Scrubber(detectors=["il_idnr"])


@pytest.mark.parametrize("v", VALID_IDNRS)
def test_idnr_valid(idnr_scrubber: Scrubber, v: str) -> None:
    matches = idnr_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_IDNRS)
def test_idnr_invalid(idnr_scrubber: Scrubber, bad: str) -> None:
    matches = idnr_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_idnr_embedded(idnr_scrubber: Scrubber) -> None:
    text = "Teudat zehut 123456782, issued 2010."
    m = idnr_scrubber.scan(text)[0]
    assert text[m.start : m.end] == "123456782"


def test_idnr_not_inside_word_or_number(idnr_scrubber: Scrubber) -> None:
    assert idnr_scrubber.scan("X123456782") == []
    assert idnr_scrubber.scan("1234567821") == []
    assert idnr_scrubber.scan("+123456782") == []


@pytest.mark.parametrize("text", ["x 12-123456782", "x 12-12345678-2"])
def test_idnr_not_after_digit_dash(idnr_scrubber: Scrubber, text: str) -> None:
    assert idnr_scrubber.scan(text) == []


def test_idnr_normalize() -> None:
    s = Scrubber(detectors=["il_idnr"], stable_tokens=True)
    assert s.clean("012345674 / 01234567-4") == "{{IL_IDNR_1}} / {{IL_IDNR_1}}"


def test_idnr_not_default() -> None:
    assert get_detectors(regions=["il"]) == []
    assert "il_idnr" not in {m.name for m in Scrubber().scan("123456782")}
