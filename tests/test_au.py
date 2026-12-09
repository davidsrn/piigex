"""Tests for Australia (au) detectors.

Valid samples are stdnum doctest values or synthetic numbers built with the
same check-digit algorithm. Negative samples share the shape but break the
check digits.
"""

from __future__ import annotations

import pytest

from piigex import Scrubber
from piigex.detectors import get_detectors

# ---------------------------------------------------------------------------
# AU_ABN
# ---------------------------------------------------------------------------

VALID_ABNS = ["83 914 571 673", "51 824 753 556", "18 123 456 789", "80 987 654 321"]
INVALID_ABNS = [
    "99 999 999 999",  # mod-89 check fails (stdnum doctest)
    "83 914 571 674",
]


@pytest.fixture()
def abn_scrubber() -> Scrubber:
    return Scrubber(detectors=["au_abn"])


@pytest.mark.parametrize("v", VALID_ABNS)
def test_abn_valid(abn_scrubber: Scrubber, v: str) -> None:
    matches = abn_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_ABNS)
def test_abn_invalid(abn_scrubber: Scrubber, bad: str) -> None:
    matches = abn_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_abn_leading_zero_not_matched(abn_scrubber: Scrubber) -> None:
    # The two check digits always form a number from 11 to 99.
    assert abn_scrubber.scan("01 914 571 673") == []


def test_abn_compact_not_matched(abn_scrubber: Scrubber) -> None:
    # The bare 11-digit form is shared with be_nn, hr_oib, pl_pesel and others;
    # au sorts first, so matching it would relabel their values.
    assert abn_scrubber.scan("83914571673") == []


def test_abn_embedded(abn_scrubber: Scrubber) -> None:
    text = "Supplier ABN 51 824 753 556, invoice attached."
    m = abn_scrubber.scan(text)[0]
    assert text[m.start : m.end] == "51 824 753 556"


def test_abn_not_inside_word_or_number(abn_scrubber: Scrubber) -> None:
    assert abn_scrubber.scan("X51 824 753 556") == []
    assert abn_scrubber.scan("51 824 753 556X") == []
    assert abn_scrubber.scan("7 51 824 753 556") == []
    assert abn_scrubber.scan("51 824 753 556 1") == []


def test_abn_not_phone_number(abn_scrubber: Scrubber) -> None:
    assert abn_scrubber.scan("+34 612 345 678") == []


def test_abn_normalize() -> None:
    s = Scrubber(detectors=["au_abn"], stable_tokens=True)
    assert s.clean("51 824 753 556") == "{{AU_ABN_1}}"


def test_abn_default_label() -> None:
    m = [x for x in Scrubber().scan("ABN 83 914 571 673") if x.valid]
    assert [x.name for x in m] == ["au_abn"]


# ---------------------------------------------------------------------------
# AU_ACN (opt-in)
# ---------------------------------------------------------------------------

VALID_ACNS = ["004 085 616", "010 499 966", "004085616", "123456780"]
INVALID_ACNS = ["999 999 999", "004 085 617"]


@pytest.fixture()
def acn_scrubber() -> Scrubber:
    return Scrubber(detectors=["au_acn"])


@pytest.mark.parametrize("v", VALID_ACNS)
def test_acn_valid(acn_scrubber: Scrubber, v: str) -> None:
    matches = acn_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_ACNS)
def test_acn_invalid(acn_scrubber: Scrubber, bad: str) -> None:
    matches = acn_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_acn_embedded(acn_scrubber: Scrubber) -> None:
    text = "Company ACN 004 085 616 (Victoria)."
    m = acn_scrubber.scan(text)[0]
    assert text[m.start : m.end] == "004 085 616"


def test_acn_not_inside_word(acn_scrubber: Scrubber) -> None:
    assert acn_scrubber.scan("X004085616") == []
    assert acn_scrubber.scan("0040856161") == []


# ---------------------------------------------------------------------------
# AU_TFN (opt-in)
# ---------------------------------------------------------------------------

VALID_TFNS = ["123 456 782", "123456782", "876543210", "12345679"]
INVALID_TFNS = ["999 999 999", "123 456 783", "12345678"]


@pytest.fixture()
def tfn_scrubber() -> Scrubber:
    return Scrubber(detectors=["au_tfn"])


@pytest.mark.parametrize("v", VALID_TFNS)
def test_tfn_valid(tfn_scrubber: Scrubber, v: str) -> None:
    matches = tfn_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_TFNS)
def test_tfn_invalid(tfn_scrubber: Scrubber, bad: str) -> None:
    matches = tfn_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_tfn_embedded(tfn_scrubber: Scrubber) -> None:
    text = "My TFN is 123 456 782, please update."
    m = tfn_scrubber.scan(text)[0]
    assert text[m.start : m.end] == "123 456 782"


def test_tfn_not_inside_word(tfn_scrubber: Scrubber) -> None:
    assert tfn_scrubber.scan("X123456782") == []
    assert tfn_scrubber.scan("123 456 782 1") == []


def test_tfn_normalize() -> None:
    s = Scrubber(detectors=["au_tfn"], stable_tokens=True)
    assert s.clean("123 456 782 / 123456782") == "{{AU_TFN_1}} / {{AU_TFN_1}}"


def test_au_opt_in_detectors_not_default() -> None:
    assert {d.name for d in get_detectors(regions=["au"])} == {"au_abn"}
    labels = {x.name for x in Scrubber().scan("123456782 and 004085616")}
    assert not labels & {"au_tfn", "au_acn"}
