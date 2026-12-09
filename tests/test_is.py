"""Tests for Iceland (is) detectors.

The package directory is ``piigex/detectors/is_`` because ``is`` is a Python
keyword; the region code stays ``is``. Valid samples are stdnum doctest values
or synthetic numbers built with the same check-digit algorithm.
"""

from __future__ import annotations

import pytest

from piigex import Scrubber
from piigex.detectors import get_detectors

VALID_KENNITALAS = [
    "120174-3399",  # individual (stdnum doctest)
    "450401-3150",  # organisation, day + 40 (stdnum doctest)
    "010190-1269",
    "450101-1259",
    "010100-9920",  # century digit 0: born 2000
]
INVALID_KENNITALAS = [
    "530575-0299",  # check digit wrong (stdnum doctest)
    "120174-3389",
    "320174-3399",  # day 32 does not exist (stdnum doctest)
    "290200-1219",  # 29 Feb 1900 does not exist
]


@pytest.fixture()
def kt_scrubber() -> Scrubber:
    return Scrubber(detectors=["is_kennitala"])


@pytest.mark.parametrize("v", VALID_KENNITALAS)
def test_kennitala_valid(kt_scrubber: Scrubber, v: str) -> None:
    matches = kt_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_KENNITALAS)
def test_kennitala_invalid(kt_scrubber: Scrubber, bad: str) -> None:
    matches = kt_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_kennitala_century_digit(kt_scrubber: Scrubber) -> None:
    # The last digit is the century marker and can only be 9 or 0.
    assert kt_scrubber.scan("120174-3395") == []


def test_kennitala_compact_not_matched(kt_scrubber: Scrubber) -> None:
    # The bare 10-digit form is shared with bg_pnf, gb_nhs, pl_nip and us_npi,
    # so only the hyphenated DDMMYY-NNNN form is matched.
    assert kt_scrubber.scan("1201743399") == []


def test_kennitala_embedded(kt_scrubber: Scrubber) -> None:
    text = "Kennitala: 450401-3150, Reykjavik."
    m = kt_scrubber.scan(text)[0]
    assert text[m.start : m.end] == "450401-3150"


def test_kennitala_not_inside_number(kt_scrubber: Scrubber) -> None:
    assert kt_scrubber.scan("1450401-3150") == []
    assert kt_scrubber.scan("450401-31501") == []


def test_kennitala_normalize() -> None:
    s = Scrubber(detectors=["is_kennitala"], stable_tokens=True)
    assert s.clean("450401-3150") == "{{IS_KENNITALA_1}}"
    assert s.scan("450401-3150")[0].value == "450401-3150"


def test_kennitala_organisation_default_label() -> None:
    m = [x for x in Scrubber().scan("450401-3150") if x.valid]
    assert [x.name for x in m] == ["is_kennitala"]


def test_kennitala_individual_tie_with_dk_cpr() -> None:
    # Individual kennitalas share DDMMYY-NNNN with dk_cpr, which wins the
    # alphabetical tie-break. The value is still scrubbed; prefer fixes the label.
    default = [x.name for x in Scrubber().scan("120174-3399") if x.valid]
    assert default == ["dk_cpr"]
    preferred = [x.name for x in Scrubber(prefer=["is"]).scan("120174-3399") if x.valid]
    assert preferred == ["is_kennitala"]


def test_kennitala_default_on() -> None:
    assert {d.name for d in get_detectors(regions=["is"])} == {"is_kennitala"}


@pytest.mark.parametrize("text", ["450401-3150-1", "1-450401-3150"])
def test_kennitala_in_dash_joined_digits_still_redacted(text: str) -> None:
    # Recall of the kennitala itself wins; neighbouring digits may stay.
    out = Scrubber().clean(text)
    assert "450401" not in out and "3150" not in out
    assert "{{IS_KENNITALA}}" in out
