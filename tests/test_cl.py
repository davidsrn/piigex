"""Tests for Chile (cl) detectors.

Valid samples are synthetic numbers built with the stdnum mod-11 check
algorithm. Negative samples share the shape but break the check character.
"""

from __future__ import annotations

import pytest

from piigex import Scrubber

VALID_RUTS = [
    "12.345.678-5",
    "7.654.321-6",
    "1.234.567-4",
    "12.345.670-K",
    "12.345.670-k",
    "12345678-5",
    "24965885-5",
]
INVALID_RUTS = ["12.345.678-K", "7.654.321-5", "12345678-9"]


@pytest.fixture()
def rut_scrubber() -> Scrubber:
    return Scrubber(detectors=["cl_rut"])


@pytest.mark.parametrize("v", VALID_RUTS)
def test_rut_valid(rut_scrubber: Scrubber, v: str) -> None:
    matches = rut_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_RUTS)
def test_rut_invalid(rut_scrubber: Scrubber, bad: str) -> None:
    matches = rut_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_rut_short_undotted_not_matched(rut_scrubber: Scrubber) -> None:
    # A 7-digit body without dots has the fi_ytunnus shape; cl sorts first.
    assert rut_scrubber.scan("7654321-6") == []
    assert [m.name for m in Scrubber().scan("7654321-6")] == ["fi_ytunnus"]


def test_rut_compact_not_matched(rut_scrubber: Scrubber) -> None:
    assert rut_scrubber.scan("123456785") == []


def test_rut_leading_zero_not_matched(rut_scrubber: Scrubber) -> None:
    # 01234567-4 is an Israeli ID written NNNNNNNN-N; RUT bodies never start with 0.
    assert rut_scrubber.scan("01234567-4") == []
    assert rut_scrubber.scan("01.234.567-4") == []


def test_rut_embedded(rut_scrubber: Scrubber) -> None:
    text = "RUT 12.345.678-5, Santiago."
    m = rut_scrubber.scan(text)[0]
    assert text[m.start : m.end] == "12.345.678-5"


def test_rut_not_inside_word_or_number(rut_scrubber: Scrubber) -> None:
    assert rut_scrubber.scan("X12.345.678-5") == []
    assert rut_scrubber.scan("12.345.678-5X") == []
    assert rut_scrubber.scan("9.12.345.678-5") == []
    assert rut_scrubber.scan("112345678-5") == []


@pytest.mark.parametrize("text", ["ref 20-12345678-5", "acct 2024-12345678-5", "9-12.345.678-5"])
def test_rut_not_after_digit_dash(rut_scrubber: Scrubber, text: str) -> None:
    assert rut_scrubber.scan(text) == []


def test_rut_normalize() -> None:
    s = Scrubber(detectors=["cl_rut"], stable_tokens=True)
    assert s.clean("12.345.670-k / 12345670-K") == "{{CL_RUT_1}} / {{CL_RUT_1}}"


def test_rut_default_label() -> None:
    m = [x for x in Scrubber().scan("RUT 12.345.678-5") if x.valid]
    assert [x.name for x in m] == ["cl_rut"]


def test_rut_dash_joined_list_keeps_second(rut_scrubber: Scrubber) -> None:
    # The digit-dash guard that stops `20-12345678-5` also stops the second RUT
    # of a list joined only by dashes; documented in the CHANGELOG.
    assert rut_scrubber.clean("12.345.678-5-12.345.678-5") == "{{CL_RUT}}-12.345.678-5"
