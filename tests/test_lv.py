"""Tests for Latvian (lv) detectors.

Vectors sourced from:
  stdnum.lv.pvn docstring: https://arthurdejong.org/python-stdnum/doc/1.20/stdnum.lv.pvn
"""

from __future__ import annotations

import pytest

from piigex import Scrubber, scan

VALID_PK = [
    "161175-19997",  # stdnum docs, old format with birth date
    "328673-00679",  # stdnum docs, new format (2017+)
]
INVALID_PK = [
    "161375-19997",  # month 13
    "328673-00677",  # bad check digit, new format
    "161175-19998",  # bad check digit, old format
]


@pytest.fixture()
def s() -> Scrubber:
    return Scrubber(detectors=["lv_pk"])


@pytest.mark.parametrize("v", VALID_PK)
def test_pk_valid(s: Scrubber, v: str) -> None:
    matches = s.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_PK)
def test_pk_invalid(s: Scrubber, bad: str) -> None:
    matches = s.scan(bad)
    if matches:
        assert not matches[0].valid


def test_pk_embedded(s: Scrubber) -> None:
    text = "Personas kods: 161175-19997, Riga"
    m = s.scan(text)
    assert len(m) == 1
    assert text[m[0].start : m[0].end] == "161175-19997"


def test_pk_compact_form_not_matched(s: Scrubber) -> None:
    assert s.scan("16117519997") == []


def test_pk_not_inside_longer_number(s: Scrubber) -> None:
    assert s.scan("1161175-19997") == []
    assert s.scan("161175-199970") == []
    assert s.scan("161175-19997-1") == []


def test_pk_legal_entity_prefix_not_matched(s: Scrubber) -> None:
    assert s.scan("400033-15204") == []


def test_pk_normalize_and_stable_token() -> None:
    scrubber = Scrubber(detectors=["lv_pk"], stable_tokens=True)
    assert scrubber.clean("161175-19997 and 161175-19997") == "{{LV_PK_1}} and {{LV_PK_1}}"


def test_pk_default_scrubber_labels_lv() -> None:
    matches = [m for m in scan("kods 161175-19997") if m.valid]
    assert [m.name for m in matches] == ["lv_pk"]
