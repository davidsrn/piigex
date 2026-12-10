"""Tests for Norway (no) detectors.

Valid samples are stdnum doctest values or synthetic numbers built with the
same check-digit algorithm. Negative samples share the shape but break a
check digit or the embedded birth date.
"""

from __future__ import annotations

import re

import pytest

from piigex import Scrubber
from piigex.detectors import get_detectors

# ---------------------------------------------------------------------------
# NO_FODSELSNUMMER
# ---------------------------------------------------------------------------

VALID_FNRS = [
    "15108695088",
    "151086 95088",
    "151086-95088",
    "41019012393",  # D-number: day + 40
    "01419012382",  # H-number: month + 40
]
INVALID_FNRS = [
    "15108695077",  # both check digits wrong
    "15108695089",  # second check digit wrong
    "29020012380",  # check digits fine, but 29 Feb 1900 does not exist
]


@pytest.fixture()
def fnr_scrubber() -> Scrubber:
    return Scrubber(detectors=["no_fodselsnummer"])


@pytest.mark.parametrize("v", VALID_FNRS)
def test_fnr_valid(fnr_scrubber: Scrubber, v: str) -> None:
    matches = fnr_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_FNRS)
def test_fnr_invalid(fnr_scrubber: Scrubber, bad: str) -> None:
    matches = fnr_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_fnr_fh_number_not_matched(fnr_scrubber: Scrubber) -> None:
    # Day 80 and above marks an FH-number, which carries no birth date.
    assert fnr_scrubber.scan("81019012345") == []


def test_fnr_embedded(fnr_scrubber: Scrubber) -> None:
    text = "Fødselsnummer: 151086 95088, takk."
    m = fnr_scrubber.scan(text)[0]
    assert text[m.start : m.end] == "151086 95088"


def test_fnr_not_inside_number(fnr_scrubber: Scrubber) -> None:
    assert fnr_scrubber.scan("115108695088") == []
    assert fnr_scrubber.scan("151086-95088-1") == []


def test_fnr_normalize() -> None:
    s = Scrubber(detectors=["no_fodselsnummer"], stable_tokens=True)
    out = s.clean("15108695088 / 151086 95088")
    assert out == "{{NO_FODSELSNUMMER_1}} / {{NO_FODSELSNUMMER_1}}"


@pytest.mark.parametrize("v", ["15108695088", "41019012393"])
def test_fnr_default_label(v: str) -> None:
    m = [x for x in Scrubber().scan(v) if x.valid]
    assert [x.name for x in m] == ["no_fodselsnummer"]


def test_fnr_does_not_relabel_pesel() -> None:
    m = [x for x in Scrubber().scan("44051401359") if x.valid]
    assert [x.name for x in m] == ["pl_pesel"]


# ---------------------------------------------------------------------------
# NO_MVA
# ---------------------------------------------------------------------------

VALID_MVAS = [
    "NO 995 525 828 MVA",
    "NO995525828MVA",
    "995525828MVA",
    "812345672 MVA",
]
INVALID_MVAS = [
    "NO 995 525 829 MVA",  # orgnr check digit wrong
    "988077918MVA",
]


@pytest.fixture()
def mva_scrubber() -> Scrubber:
    return Scrubber(detectors=["no_mva"])


@pytest.mark.parametrize("v", VALID_MVAS)
def test_mva_valid(mva_scrubber: Scrubber, v: str) -> None:
    matches = mva_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_MVAS)
def test_mva_invalid(mva_scrubber: Scrubber, bad: str) -> None:
    matches = mva_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_mva_requires_suffix_and_8_or_9(mva_scrubber: Scrubber) -> None:
    assert mva_scrubber.scan("NO 995 525 828") == []
    assert mva_scrubber.scan("123456785MVA") == []


def test_mva_embedded(mva_scrubber: Scrubber) -> None:
    text = "Org.nr. NO 995 525 828 MVA, Oslo."
    m = mva_scrubber.scan(text)[0]
    assert text[m.start : m.end] == "NO 995 525 828 MVA"


def test_mva_not_inside_word(mva_scrubber: Scrubber) -> None:
    assert mva_scrubber.scan("X995525828MVA") == []
    assert mva_scrubber.scan("995525828MVAS") == []


def test_mva_default_label() -> None:
    m = [x for x in Scrubber().scan("995525828MVA") if x.valid]
    assert [x.name for x in m] == ["no_mva"]


# ---------------------------------------------------------------------------
# NO_ORGNR (opt-in)
# ---------------------------------------------------------------------------

VALID_ORGNRS = ["988077917", "988 077 917", "900000006", "812345672"]
INVALID_ORGNRS = ["988077918", "988 077 910"]


@pytest.fixture()
def orgnr_scrubber() -> Scrubber:
    return Scrubber(detectors=["no_orgnr"])


@pytest.mark.parametrize("v", VALID_ORGNRS)
def test_orgnr_valid(orgnr_scrubber: Scrubber, v: str) -> None:
    matches = orgnr_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_ORGNRS)
def test_orgnr_invalid(orgnr_scrubber: Scrubber, bad: str) -> None:
    matches = orgnr_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_orgnr_first_digit_8_or_9(orgnr_scrubber: Scrubber) -> None:
    assert orgnr_scrubber.scan("123456785") == []


def test_orgnr_embedded(orgnr_scrubber: Scrubber) -> None:
    text = "Organisasjonsnummer 988 077 917 er registrert."
    m = orgnr_scrubber.scan(text)[0]
    assert text[m.start : m.end] == "988 077 917"


def test_orgnr_not_inside_word(orgnr_scrubber: Scrubber) -> None:
    assert orgnr_scrubber.scan("X988077917") == []
    assert orgnr_scrubber.scan("9988077917") == []


def test_orgnr_opt_in_only() -> None:
    names = {d.name for d in get_detectors(regions=["no"])}
    assert names == {"no_fodselsnummer", "no_mva"}
    # A bare 9-digit number keeps its existing default label.
    assert "no_orgnr" not in {x.name for x in Scrubber().scan("988077917")}


def test_fnr_prefer_fixes_label() -> None:
    # 01019049961 also passes hr_oib, which wins the alphabetical tie-break.
    assert [x.name for x in Scrubber().scan("01019049961") if x.valid] == ["hr_oib"]
    preferred = Scrubber(prefer=["no"]).scan("01019049961")
    assert [x.name for x in preferred if x.valid] == ["no_fodselsnummer"]


def test_invalid_mva_does_not_hide_valid_digits() -> None:
    out = Scrubber().clean("-NO897817215MVA-155")
    assert re.search(r"\d{9}", out) is None
