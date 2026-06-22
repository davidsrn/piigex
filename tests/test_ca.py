"""Tests for Canada (ca) detectors.

Positive vectors sourced from:
  ca_sin: https://www.canada.ca/en/employment-social-development/services/sin.html
    https://en.wikipedia.org/wiki/Social_Insurance_Number
    Luhn check; first digit 0 not issued, 8 reserved, 9 = temporary resident.
    Trivial examples: N00000000X where X satisfies Luhn (e.g. 100000009).
  ca_bn: https://www.canada.ca/en/services/taxes/business-number.html
    BN15 form (9-digit root + 2-letter program code + 4-digit reference).
    Root 123026635 from stdnum doctest.
  ca_bc_phn: https://www2.gov.bc.ca/gov/content/health/health-drug-coverage/msp
    10 digits; first digit always 9; MOD-11 check.
    Vectors computed by brute-force over stdnum.ca.bc_phn.is_valid.
"""

from __future__ import annotations

import pytest

from piigex import Scrubber
from piigex.detectors import get_detectors

# ---------------------------------------------------------------------------
# 1. CA_SIN
# ---------------------------------------------------------------------------
# Luhn check; trivially valid: N * 10^8 + last digit satisfying Luhn.
# 100000009 … 700000003: each leading digit range verified against stdnum.
# 123456782, 130692544: natural-looking examples verified against stdnum.
# 900000001: 9-prefix (temporary resident) — valid per spec.

VALID_SINS = [
    "100000009",
    "200000008",
    "300000007",
    "400000006",
    "500000005",
    "600000004",
    "700000003",
    "123456782",
    "130692544",
    "900000001",
]

VALID_SINS_FORMATTED = [
    "100-000-009",
    "123-456-782",
    "130-692-544",
    "900-000-001",
]

INVALID_SINS = [
    "100000008",  # Luhn wrong (correct last digit is 9)
    "200000007",  # correct is 8
    "300000006",  # correct is 7
    "123456780",  # correct is 2
    "000000000",  # first digit 0 — not issued
]


@pytest.fixture()
def sin_scrubber() -> Scrubber:
    return Scrubber(detectors=["ca_sin"])


@pytest.mark.parametrize("v", VALID_SINS)
def test_sin_compact_not_matched(sin_scrubber: Scrubber, v: str) -> None:
    # Compact 9-digit SINs are intentionally not matched: they collide with fr_siren
    # and other 9-digit Luhn-valid shapes. Only the formatted NNN-NNN-NNN form is detected.
    assert sin_scrubber.scan(v) == []


@pytest.mark.parametrize("v", VALID_SINS_FORMATTED)
def test_sin_valid_formatted(sin_scrubber: Scrubber, v: str) -> None:
    matches = sin_scrubber.scan(v)
    assert len(matches) == 1
    assert matches[0].valid is True


@pytest.mark.parametrize("bad", INVALID_SINS)
def test_sin_invalid_rejected(sin_scrubber: Scrubber, bad: str) -> None:
    # Compact form is not matched at all (see test_sin_compact_not_matched).
    assert sin_scrubber.scan(bad) == []


@pytest.mark.parametrize("bad", INVALID_SINS)
def test_sin_invalid_not_redacted(sin_scrubber: Scrubber, bad: str) -> None:
    assert bad in sin_scrubber.clean(f"SIN: {bad}")


def test_sin_embedded_span(sin_scrubber: Scrubber) -> None:
    text = "Employee SIN: 123-456-782 on file."
    matches = sin_scrubber.scan(text)
    assert len(matches) == 1
    assert text[matches[0].start : matches[0].end] == "123-456-782"


def test_sin_not_inside_word(sin_scrubber: Scrubber) -> None:
    assert sin_scrubber.scan("X123456782") == []
    assert sin_scrubber.scan("123456782Y") == []


def test_sin_formatted_distinct_from_ssn(sin_scrubber: Scrubber) -> None:
    # US SSN format is NNN-NN-NNNN; SIN is NNN-NNN-NNN — different dash positions.
    # A formatted SSN must not match the SIN pattern.
    assert sin_scrubber.scan("123-45-6789") == []


def test_sin_not_matched_by_ssn_detector() -> None:
    s = Scrubber(detectors=["us_ssn"])
    # Formatted SIN (NNN-NNN-NNN) should not match the SSN pattern (NNN-NN-NNNN)
    assert s.scan("123-456-782") == []


# ---------------------------------------------------------------------------
# 2. CA_BN (opt-in — BN15 form only)
# ---------------------------------------------------------------------------
# BN15: 9-digit root + 2-letter program code + 4-digit reference.
# Root 123026635 from stdnum doctest; program codes RC/RP/RT verified valid.

VALID_BN15S = [
    "123026635RC0001",
    "123026635RP0001",
    "123026635RT0001",
]

INVALID_BN15S = [
    "123026630RC0001",  # root check digit wrong (correct root is 123026635)
    "123026635RC9999",  # valid root but stdnum should still reject invalid reference
]


@pytest.fixture()
def bn_scrubber() -> Scrubber:
    return Scrubber(detectors=["ca_bn"])


def test_bn_not_in_default_set() -> None:
    names = {d.name for d in get_detectors(regions=["ca"])}
    assert "ca_bn" not in names


@pytest.mark.parametrize("v", VALID_BN15S)
def test_bn_valid(bn_scrubber: Scrubber, v: str) -> None:
    matches = bn_scrubber.scan(v)
    assert len(matches) == 1
    assert matches[0].name == "ca_bn"
    assert matches[0].valid is True


def test_bn_invalid_root(bn_scrubber: Scrubber) -> None:
    bad = "123026630RC0001"
    from stdnum.ca import bn

    if not bn.is_valid(bad):
        matches = bn_scrubber.scan(bad)
        assert len(matches) == 1
        assert matches[0].valid is False


def test_bn_embedded_span(bn_scrubber: Scrubber) -> None:
    text = "CRA account: 123026635RC0001 — payroll"
    matches = bn_scrubber.scan(text)
    assert len(matches) == 1
    assert text[matches[0].start : matches[0].end] == "123026635RC0001"


def test_bn_not_inside_word(bn_scrubber: Scrubber) -> None:
    assert bn_scrubber.scan("X123026635RC0001") == []
    assert bn_scrubber.scan("123026635RC0001Z") == []


def test_bn_compact_not_matched() -> None:
    # The bare 9-digit BN root must not be matched (only BN15 is in the pattern)
    s = Scrubber(detectors=["ca_bn"])
    assert s.scan("123026635") == []


# ---------------------------------------------------------------------------
# 3. CA_BC_PHN (opt-in — BC only)
# ---------------------------------------------------------------------------
# 10 digits, first digit always 9, MOD-11 check.
# Vectors computed via stdnum.ca.bc_phn.is_valid brute-force.

VALID_BC_PHNS = [
    "9000000000",
    "9000000018",
    "9000000025",
    "9000000032",
    "9698658215",
]

VALID_BC_PHNS_FORMATTED = [
    "9000 000 000",
    "9698 658 215",
]

INVALID_BC_PHNS = [
    "9000000001",  # MOD-11 wrong
    "9000000002",  # MOD-11 wrong
    "9698658216",  # correct last digit is 5
]


@pytest.fixture()
def bc_phn_scrubber() -> Scrubber:
    return Scrubber(detectors=["ca_bc_phn"])


def test_bc_phn_not_in_default_set() -> None:
    names = {d.name for d in get_detectors(regions=["ca"])}
    assert "ca_bc_phn" not in names


@pytest.mark.parametrize("v", VALID_BC_PHNS)
def test_bc_phn_valid_compact(bc_phn_scrubber: Scrubber, v: str) -> None:
    matches = bc_phn_scrubber.scan(v)
    assert len(matches) == 1
    assert matches[0].name == "ca_bc_phn"
    assert matches[0].valid is True


@pytest.mark.parametrize("v", VALID_BC_PHNS_FORMATTED)
def test_bc_phn_valid_formatted(bc_phn_scrubber: Scrubber, v: str) -> None:
    matches = bc_phn_scrubber.scan(v)
    assert len(matches) == 1
    assert matches[0].valid is True


@pytest.mark.parametrize("bad", INVALID_BC_PHNS)
def test_bc_phn_invalid_rejected(bc_phn_scrubber: Scrubber, bad: str) -> None:
    matches = bc_phn_scrubber.scan(bad)
    assert len(matches) == 1
    assert matches[0].valid is False


@pytest.mark.parametrize("bad", INVALID_BC_PHNS)
def test_bc_phn_invalid_not_redacted(bc_phn_scrubber: Scrubber, bad: str) -> None:
    assert bad in bc_phn_scrubber.clean(f"PHN: {bad}")


def test_bc_phn_embedded_span(bc_phn_scrubber: Scrubber) -> None:
    text = "Patient PHN: 9698 658 215 — BC MSP"
    matches = bc_phn_scrubber.scan(text)
    assert len(matches) == 1
    assert text[matches[0].start : matches[0].end] == "9698 658 215"


def test_bc_phn_not_inside_longer_digit_string(bc_phn_scrubber: Scrubber) -> None:
    assert bc_phn_scrubber.scan("19000000000") == []
    assert bc_phn_scrubber.scan("90000000000") == []


# ---------------------------------------------------------------------------
# 4. Default CA set
# ---------------------------------------------------------------------------


def test_default_ca_set() -> None:
    names = {d.name for d in get_detectors(regions=["ca"])}
    assert names == {"ca_sin"}
