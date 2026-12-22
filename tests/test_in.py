"""Tests for India (in) detectors.

Valid samples are synthetic: Aadhaar numbers built with the Verhoeff check
digit, PANs built from the documented letter layout. Negative samples share
the shape but break the check digit or a structural rule.
"""

from __future__ import annotations

import pytest

from piigex import Scrubber, TokenMap, restore
from piigex.strategies import Mask

# ---------------------------------------------------------------------------
# IN_AADHAAR
# ---------------------------------------------------------------------------

VALID_AADHAARS = ["2341 2341 2346", "9876 5432 1096", "4567-8912-3451"]
INVALID_AADHAARS = [
    "2341 2341 2345",  # wrong Verhoeff check digit
    "9876-5432-1097",
]


@pytest.fixture()
def aadhaar_scrubber() -> Scrubber:
    return Scrubber(detectors=["in_aadhaar"])


@pytest.mark.parametrize("v", VALID_AADHAARS)
def test_aadhaar_valid(aadhaar_scrubber: Scrubber, v: str) -> None:
    matches = aadhaar_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_AADHAARS)
def test_aadhaar_invalid(aadhaar_scrubber: Scrubber, bad: str) -> None:
    matches = aadhaar_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_aadhaar_leading_zero_or_one_not_matched(aadhaar_scrubber: Scrubber) -> None:
    assert aadhaar_scrubber.scan("1234 5678 9010") == []
    assert aadhaar_scrubber.scan("0123 4567 8901") == []


def test_aadhaar_compact_not_matched(aadhaar_scrubber: Scrubber) -> None:
    # The bare 12-digit form is shared with be_eid and es_nss.
    assert aadhaar_scrubber.scan("234123412346") == []


def test_aadhaar_embedded(aadhaar_scrubber: Scrubber) -> None:
    text = "Aadhaar 2341 2341 2346 linked."
    m = aadhaar_scrubber.scan(text)[0]
    assert text[m.start : m.end] == "2341 2341 2346"


def test_aadhaar_not_inside_word_or_number(aadhaar_scrubber: Scrubber) -> None:
    assert aadhaar_scrubber.scan("X2341 2341 2346") == []
    assert aadhaar_scrubber.scan("2341 2341 2346X") == []
    assert aadhaar_scrubber.scan("7 2341 2341 2346") == []
    assert aadhaar_scrubber.scan("2341 2341 2346 1") == []


@pytest.mark.parametrize("text", ["Card 2345-6789-0124-4567", "Card 2345 6789 0124 4567"])
def test_aadhaar_not_prefix_of_16_digit_run(aadhaar_scrubber: Scrubber, text: str) -> None:
    assert aadhaar_scrubber.scan(text) == []


def test_aadhaar_not_after_dash_group(aadhaar_scrubber: Scrubber) -> None:
    assert aadhaar_scrubber.scan("4567-2345-6789-0124") == []


def test_aadhaar_not_after_plus(aadhaar_scrubber: Scrubber) -> None:
    assert aadhaar_scrubber.scan("+2345 6789 0124") == []


def test_aadhaar_normalize() -> None:
    s = Scrubber(detectors=["in_aadhaar"], stable_tokens=True)
    assert s.clean("2341 2341 2346 / 2341-2341-2346") == "{{IN_AADHAAR_1}} / {{IN_AADHAAR_1}}"


def test_aadhaar_not_credit_card() -> None:
    m = [x for x in Scrubber().scan("4111 1111 1111 1111") if x.valid]
    assert [x.name for x in m] == ["intl_credit_card"]


@pytest.mark.parametrize("sep", ["\n", "\r\n", "\r", " \n  ", "\u2028"])
@pytest.mark.parametrize("validate", [True, False])
@pytest.mark.parametrize(
    "numbers",
    [
        # The first 16 digits pass Luhn, over the line break.
        ["4372 2227 6025", "8022 4322 0828"],
        ["2341 2341 2346", "4871 6674 3074", "3413 6072 6016", "9876 5432 1096"],
        # So do the next 16.
        ["4526 4840 3172", "8937 4127 6149", "4769 2479 8462"],
    ],
)
def test_aadhaar_list_not_cut_by_a_card(numbers: list[str], validate: bool, sep: str) -> None:
    text = sep.join(numbers)
    s = Scrubber(validate=validate)
    assert [(m.name, m.value) for m in s.scan(text)] == [("in_aadhaar", n) for n in numbers]
    s = Scrubber(validate=validate, stable_tokens=True)
    tokens = TokenMap()
    out = s.clean(text, token_map=tokens)
    assert out == sep.join(f"{{{{IN_AADHAAR_{i + 1}}}}}" for i in range(len(numbers)))
    assert restore(out, tokens.to_map()) == text


@pytest.mark.parametrize("sep", ["\n", "\r\n", "\n  "])
@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # A broken card whose last group starts a valid Aadhaar: both are redacted.
        ("4111 1111 1111\n8843 1016 2093", "{{CREDIT_CARD}} {{IN_AADHAAR}}"),
        ("card 4111 1111\n1111 1111, 2341 2341 2346", "card {{CREDIT_CARD}}, {{IN_AADHAAR}}"),
        ("2341 2341 2346\n4111 1111 1111\n1111", "{{IN_AADHAAR}}\n{{CREDIT_CARD}}"),
        ("4111 1111 1111\n1111\n2341 2341 2346", "{{CREDIT_CARD}}\n{{IN_AADHAAR}}"),
        # The Aadhaar and the first group of the card pass Luhn too.
        ("4941 9577 4644\n4111 1111 1111 1111", "{{IN_AADHAAR}}\n{{CREDIT_CARD}}"),
    ],
)
def test_aadhaar_next_to_a_card(text: str, expected: str, sep: str) -> None:
    assert Scrubber().clean(text.replace("\n", sep)) == expected.replace("\n", sep)


@pytest.mark.parametrize(
    ("text", "expected", "masked"),
    [
        # Redacted by 1.1.0 as an email.
        (
            "5893 8435 3409 7268-john.doe@example.com",
            "{{CREDIT_CARD_1}}-{{EMAIL_1}}",
            "**** **** **** 7268-********",
        ),
        (
            "4941 9577 4644 4111 1111 1111 1111 ok",
            "{{CREDIT_CARD_1}} {{CREDIT_CARD_2}} ok",
            "**** **** **** 4111 ******** ok",
        ),
        (
            "4111 1111 1111\n8843 1\u200b016 2093.",
            "{{CREDIT_CARD_1}} {{IN_AADHAAR_1}}.",
            "**** **** ****\n8843 ********.",
        ),
        ("4111 1111 1111 1111 12/27", "{{CREDIT_CARD_1}} 12/27", "**** **** **** 1111 12/27"),
        ("4111 1111 1111 1111 123", "{{CREDIT_CARD_1}} 123", "**** **** **** 1111 123"),
    ],
)
def test_value_that_starts_inside_a_card(text: str, expected: str, masked: str) -> None:
    tokens = TokenMap()
    out = Scrubber(stable_tokens=True).clean(text, token_map=tokens)
    assert out == expected
    assert restore(out, tokens.to_map()) == text
    assert Scrubber(strategy=Mask()).clean(text) == masked


def test_card_alone_still_covers_the_line_break() -> None:
    s = Scrubber(detectors=["intl_credit_card"])
    assert s.clean("4372 2227 6025\n8022 4322 0828") == "{{CREDIT_CARD}} 4322 0828"


# ---------------------------------------------------------------------------
# IN_PAN
# ---------------------------------------------------------------------------

VALID_PANS = ["ABCPE1234F", "AAACB5678K", "XYZFT0001Z"]
INVALID_PANS = ["ABCPE0000F"]


@pytest.fixture()
def pan_scrubber() -> Scrubber:
    return Scrubber(detectors=["in_pan"])


@pytest.mark.parametrize("v", VALID_PANS)
def test_pan_valid(pan_scrubber: Scrubber, v: str) -> None:
    matches = pan_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("bad", INVALID_PANS)
def test_pan_invalid(pan_scrubber: Scrubber, bad: str) -> None:
    matches = pan_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_pan_unknown_holder_type_not_matched(pan_scrubber: Scrubber) -> None:
    assert pan_scrubber.scan("ABCDE1234F") == []


def test_pan_embedded(pan_scrubber: Scrubber) -> None:
    text = "PAN: ABCPE1234F (individual)."
    m = pan_scrubber.scan(text)[0]
    assert text[m.start : m.end] == "ABCPE1234F"


def test_pan_not_inside_word(pan_scrubber: Scrubber) -> None:
    assert pan_scrubber.scan("XABCPE1234F") == []
    assert pan_scrubber.scan("ABCPE1234FX") == []
    assert pan_scrubber.scan("abcpe1234f") == []


def test_pan_default_label() -> None:
    m = [x for x in Scrubber().scan("PAN ABCPE1234F") if x.valid]
    assert [x.name for x in m] == ["in_pan"]
