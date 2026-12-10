"""Tests for Brazil (br) detectors.

Valid samples are synthetic numbers built with the stdnum check-digit
algorithm. Negative samples share the shape but break the check digits.
"""

from __future__ import annotations

import pytest

from piigex import Scrubber

# ---------------------------------------------------------------------------
# BR_CPF
# ---------------------------------------------------------------------------

VALID_CPFS = ["123.456.789-09", "987.654.321-00", "111.444.777-35", "123456789-09"]
INVALID_CPFS = ["123.456.789-00", "111.444.777-53", "000.000.000-00"]


@pytest.fixture()
def cpf_scrubber() -> Scrubber:
    return Scrubber(detectors=["br_cpf"])


@pytest.mark.parametrize("v", VALID_CPFS)
def test_cpf_valid(cpf_scrubber: Scrubber, v: str) -> None:
    matches = cpf_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_CPFS)
def test_cpf_invalid(cpf_scrubber: Scrubber, bad: str) -> None:
    matches = cpf_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_cpf_compact_not_matched(cpf_scrubber: Scrubber) -> None:
    # The bare 11-digit form is shared with pl_pesel, hr_oib, tr_tckimlik and others.
    assert cpf_scrubber.scan("12345678909") == []


def test_cpf_embedded(cpf_scrubber: Scrubber) -> None:
    text = "Cliente CPF 123.456.789-09, conta ativa."
    m = cpf_scrubber.scan(text)[0]
    assert text[m.start : m.end] == "123.456.789-09"


def test_cpf_not_inside_word_or_number(cpf_scrubber: Scrubber) -> None:
    assert cpf_scrubber.scan("X123.456.789-09") == []
    assert cpf_scrubber.scan("123.456.789-09X") == []
    assert cpf_scrubber.scan("1.123.456.789-09") == []
    assert cpf_scrubber.scan("123.456.789-091") == []


@pytest.mark.parametrize("text", ["x 99-123.456.789-09", "x 99-123456789-09"])
def test_cpf_not_after_digit_dash(cpf_scrubber: Scrubber, text: str) -> None:
    assert cpf_scrubber.scan(text) == []


def test_cpf_followed_by_dash_digits_still_redacted(cpf_scrubber: Scrubber) -> None:
    assert cpf_scrubber.clean("123.456.789-09-1") == "{{BR_CPF}}-1"


def test_cpf_normalize() -> None:
    s = Scrubber(detectors=["br_cpf"], stable_tokens=True)
    assert s.clean("123.456.789-09 / 123456789-09") == "{{BR_CPF_1}} / {{BR_CPF_1}}"


def test_cpf_default_label() -> None:
    m = [x for x in Scrubber().scan("CPF 111.444.777-35") if x.valid]
    assert [x.name for x in m] == ["br_cpf"]


# ---------------------------------------------------------------------------
# BR_CNPJ
# ---------------------------------------------------------------------------

VALID_CNPJS = ["11.222.333/0001-81", "12.345.678/0001-95", "12.ABC.345/01DE-35"]
INVALID_CNPJS = ["11.222.333/0001-18", "12.345.678/0001-59", "00.000.000/0000-00"]


@pytest.fixture()
def cnpj_scrubber() -> Scrubber:
    return Scrubber(detectors=["br_cnpj"])


@pytest.mark.parametrize("v", VALID_CNPJS)
def test_cnpj_valid(cnpj_scrubber: Scrubber, v: str) -> None:
    matches = cnpj_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_CNPJS)
def test_cnpj_invalid(cnpj_scrubber: Scrubber, bad: str) -> None:
    matches = cnpj_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_cnpj_compact_not_matched(cnpj_scrubber: Scrubber) -> None:
    # The bare 14-digit form is shared with fr_siret.
    assert cnpj_scrubber.scan("11222333000181") == []


def test_cnpj_embedded(cnpj_scrubber: Scrubber) -> None:
    text = "Fornecedor CNPJ 11.222.333/0001-81 (matriz)."
    m = cnpj_scrubber.scan(text)[0]
    assert text[m.start : m.end] == "11.222.333/0001-81"


def test_cnpj_not_inside_word(cnpj_scrubber: Scrubber) -> None:
    assert cnpj_scrubber.scan("X11.222.333/0001-81") == []
    assert cnpj_scrubber.scan("11.222.333/0001-81X") == []
    assert cnpj_scrubber.scan("9.11.222.333/0001-81") == []
    assert cnpj_scrubber.scan("11.222.333/0001-811") == []


def test_cnpj_lowercase_not_matched(cnpj_scrubber: Scrubber) -> None:
    assert cnpj_scrubber.scan("12.abc.345/01de-35") == []


def test_cnpj_normalize() -> None:
    s = Scrubber(detectors=["br_cnpj"], stable_tokens=True)
    assert s.clean("12.ABC.345/01DE-35") == "{{BR_CNPJ_1}}"
    assert Scrubber().scan("11.222.333/0001-81")[0].name == "br_cnpj"
