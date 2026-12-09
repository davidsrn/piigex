"""Tests for Switzerland (ch) detectors.

Valid samples are stdnum doctest values or synthetic numbers built with the
same check-digit algorithm. Negative samples share the shape but break the
check digit or a structural rule.
"""

from __future__ import annotations

import re

import pytest

from piigex import Scrubber
from piigex.detectors import get_detectors

# ---------------------------------------------------------------------------
# CH_AHV
# ---------------------------------------------------------------------------

VALID_AHVS = [
    "756.9217.0769.85",
    "7569217076985",
    "756.1234.5678.97",
    "7560000000002",
]
INVALID_AHVS = [
    "756.9217.0769.84",  # EAN-13 check digit wrong
    "7561234567890",  # correct check digit is 7
]


@pytest.fixture()
def ahv_scrubber() -> Scrubber:
    return Scrubber(detectors=["ch_ahv"])


@pytest.mark.parametrize("v", VALID_AHVS)
def test_ahv_valid(ahv_scrubber: Scrubber, v: str) -> None:
    matches = ahv_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_AHVS)
def test_ahv_invalid(ahv_scrubber: Scrubber, bad: str) -> None:
    matches = ahv_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_ahv_requires_756_prefix(ahv_scrubber: Scrubber) -> None:
    assert ahv_scrubber.scan("123.4567.8910.19") == []
    assert ahv_scrubber.scan("1234567891019") == []


def test_ahv_embedded(ahv_scrubber: Scrubber) -> None:
    text = "AHV-Nr. 756.9217.0769.85, Ausweis liegt bei."
    m = ahv_scrubber.scan(text)[0]
    assert text[m.start : m.end] == "756.9217.0769.85"


def test_ahv_not_inside_word(ahv_scrubber: Scrubber) -> None:
    assert ahv_scrubber.scan("x7569217076985") == []
    assert ahv_scrubber.scan("7569217076985x") == []


def test_ahv_normalize(ahv_scrubber: Scrubber) -> None:
    s = Scrubber(detectors=["ch_ahv"], stable_tokens=True)
    assert s.clean("756.9217.0769.85 / 7569217076985") == "{{CH_AHV_1}} / {{CH_AHV_1}}"


@pytest.mark.parametrize("v", ["7569217076985", "7560000000002"])
def test_ahv_default_label(v: str) -> None:
    # 13-digit compact form also fits ro_cnp and si_emso; the 756 prefix and
    # EAN-13 check keep the default label on ch_ahv.
    matches = [m for m in Scrubber().scan(v) if m.valid]
    assert [m.name for m in matches] == ["ch_ahv"]


# ---------------------------------------------------------------------------
# CH_UID
# ---------------------------------------------------------------------------

VALID_UIDS = [
    "CHE-100.155.212",
    "CHE100155212",
    "CHE-123.456.788",
    "CHE 987.654.326",
]
INVALID_UIDS = [
    "CHE-100.155.213",  # mod-11 check digit wrong
    "CHE-123.456.789",  # correct check digit is 8
]


@pytest.fixture()
def uid_scrubber() -> Scrubber:
    return Scrubber(detectors=["ch_uid"])


@pytest.mark.parametrize("v", VALID_UIDS)
def test_uid_valid(uid_scrubber: Scrubber, v: str) -> None:
    matches = uid_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_UIDS)
def test_uid_invalid(uid_scrubber: Scrubber, bad: str) -> None:
    matches = uid_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_uid_bare_digits_not_matched(uid_scrubber: Scrubber) -> None:
    # Without the CHE prefix the UID is a 9-digit number shared with fr_siren,
    # us_ssn and others, so it is not matched.
    assert uid_scrubber.scan("100.155.212") == []
    assert uid_scrubber.scan("100155212") == []


def test_uid_embedded(uid_scrubber: Scrubber) -> None:
    text = "Firma (UID CHE-100.155.212) in Bern."
    m = uid_scrubber.scan(text)[0]
    assert text[m.start : m.end] == "CHE-100.155.212"


def test_uid_not_inside_word(uid_scrubber: Scrubber) -> None:
    assert uid_scrubber.scan("XCHE100155212") == []
    assert uid_scrubber.scan("CHE100155212X") == []


def test_uid_normalize() -> None:
    s = Scrubber(detectors=["ch_uid"], stable_tokens=True)
    assert s.clean("CHE-100.155.212 CHE100155212") == "{{CH_UID_1}} {{CH_UID_1}}"


# ---------------------------------------------------------------------------
# CH_VAT
# ---------------------------------------------------------------------------

VALID_VATS = [
    "CHE-107.787.577 IVA",
    "CHE-100.155.212 MWST",
    "CHE100155212TVA",
    "CHE-123.456.788 TPV",
]
INVALID_VATS = [
    "CHE-107.787.578 IVA",  # UID check digit wrong
    "CHE-123.456.789 MWST",
]


@pytest.fixture()
def vat_scrubber() -> Scrubber:
    return Scrubber(detectors=["ch_vat"])


@pytest.mark.parametrize("v", VALID_VATS)
def test_vat_valid(vat_scrubber: Scrubber, v: str) -> None:
    matches = vat_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_VATS)
def test_vat_invalid(vat_scrubber: Scrubber, bad: str) -> None:
    matches = vat_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_vat_requires_known_suffix(vat_scrubber: Scrubber) -> None:
    assert vat_scrubber.scan("CHE-100.155.212") == []
    assert vat_scrubber.scan("CHE-100.155.212 VAT") == []


def test_vat_embedded(vat_scrubber: Scrubber) -> None:
    text = "MWST-Nr.: CHE-100.155.212 MWST."
    m = vat_scrubber.scan(text)[0]
    assert text[m.start : m.end] == "CHE-100.155.212 MWST"


def test_vat_not_inside_word(vat_scrubber: Scrubber) -> None:
    assert vat_scrubber.scan("CHE-100.155.212 MWSTX") == []


def test_vat_beats_uid_on_length() -> None:
    m = [x for x in Scrubber().scan("CHE-107.787.577 IVA") if x.valid]
    assert [(x.name, x.value) for x in m] == [("ch_vat", "CHE-107.787.577 IVA")]


def test_uid_default_label() -> None:
    m = [x for x in Scrubber().scan("CHE-100.155.212") if x.valid]
    assert [x.name for x in m] == ["ch_uid"]


def test_ch_all_default_on() -> None:
    names = {d.name for d in get_detectors(regions=["ch"])}
    assert names == {"ch_ahv", "ch_uid", "ch_vat"}


# ---------------------------------------------------------------------------
# Redaction regressions
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    ["CHE-300000006", "-CHE-995975789.9753", "CHE630476055TVA/499370"],
)
def test_invalid_che_match_does_not_hide_valid_digits(text: str) -> None:
    # An invalid ch_uid/ch_vat candidate must not stop an inner valid number
    # (pt_nif, us_itin) from being redacted.
    out = Scrubber().clean(text)
    assert re.search(r"\d{9}", out) is None


@pytest.mark.parametrize(
    ("text", "ahv"),
    [
        ("756.9217.0769.85-1", "756.9217.0769.85"),
        ("756.8645.8382.26-1555735", "756.8645.8382.26"),
    ],
)
def test_ahv_followed_by_dash_digits_still_redacted(text: str, ahv: str) -> None:
    # Recall of the AHV itself wins; trailing digits after the dash may stay.
    out = Scrubber().clean(text)
    assert ahv not in out
    assert "756" not in out and "8382" not in out and "0769" not in out
    assert out.startswith("{{CH_AHV}}")
