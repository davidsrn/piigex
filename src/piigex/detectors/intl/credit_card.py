from __future__ import annotations

import re

from piigex.detectors import register
from piigex.detectors.base import Detector

_STRIP = re.compile(r"[\s\-.]")
_LB = r"[ \t]{0,8}(?:\r\n|\r|\n)[ \t]{0,8}"
# The ranges Maestro cards are known to use, not all of 50, 56-58 and 6: Luhn passes one
# random number in ten.
_MAESTRO = r"(?:50(?:18|20|38)|5893|6304|6759|676[1-3])"


def _groups(*sizes: int, mixed: bool = True) -> str:
    # The digit groups after the first four: compact, with single spaces or dashes, with
    # dots, or with one line break in place of one space. With mixed, spaces, dashes and
    # no separator may alternate; otherwise one separator is used throughout.
    rest = [rf"\d{{{n}}}" for n in sizes]
    seps = [r"[ \-]?", r"\."] if mixed else ["", "[ ]", "-", r"\."]
    alts = ["".join(sep + g for g in rest) for sep in seps]
    for i in range(len(rest)):
        alts.append("".join((_LB if i == j else "[ ]") + g for j, g in enumerate(rest)))
    return f"(?:{'|'.join(alts)})"


# First groups of the 16-digit cards. _MAIN keeps its loose separators. The others take one
# separator throughout, so that the end of another number does not join a card after it.
_MAIN = r"(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|6(?:011|22[1-9]|[45]\d{2}))"
_MORE = (
    rf"(?:62(?!2[1-9])\d{{2}}|35(?:2[89]|[3-8]\d)|{_MAESTRO}"
    r"|50(?:8[5-9]|41|6[67]|9\d)|636[23]|9792)"
)
_MAIN_16 = rf"{_MAIN}{_groups(4, 4, 4)}"
_MORE_16 = rf"{_MORE}{_groups(4, 4, 4, mixed=False)}"
_AMEX = rf"3[47]\d{{2}}{_groups(6, 5)}"
_SEP = rf"(?:[ \-]|{_LB})"


def _luhn_valid(number: str) -> bool:
    # https://en.wikipedia.org/wiki/Luhn_algorithm
    total = 0
    for i, d in enumerate(reversed(number)):
        n = int(d)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


class CreditCardDetector(Detector):
    # Payment card numbers: Visa, Mastercard, Amex, Discover, JCB, Diners Club, UnionPay,
    # Maestro, and the RuPay, Elo and Troy ranges outside those.
    # Luhn algorithm: https://en.wikipedia.org/wiki/Payment_card_number
    # Groups are 4-6-5 for 15-digit Amex, 4-6-4 for 14-digit Diners, 4-4-4-4 for 16 digits
    # and 4-4-4-4-3 for 19, also split by dots, or with one line break in place of one
    # space. Only UnionPay and Maestro have 17 and 18 digits, and only written compact.
    name = "intl_credit_card"
    token = "CREDIT_CARD"
    region = "intl"
    feasibility = "high"
    default_enabled = True
    # Not a bare "card", which also names identity cards.
    context = (
        "credit card",
        "debit card",
        "payment card",
        "carte bancaire",
        "tarjeta de crédito",
        "tarjeta de credito",
        "diners",
        "unionpay",
        "maestro",
    )
    # A 16-digit card may be followed by a three-digit code or amount.
    _retreat_seps = " \t-.\r\n"
    _may_cut = True

    pattern = re.compile(
        r"(?<!\d)"
        r"(?:"
        # Amex: 3[47]XX XXXXXX XXXXX (15 digits)
        rf"{_AMEX}"
        r"|"
        # Diners Club: 300-305, 309, 36, 38, 39 (14 digits). The last group is not the
        # first one of a card that follows
        rf"3(?:0[0-59]|[689]\d)\d(?=(?:\d{{10}}|\D{{1,18}}\d{{6}}\D{{1,18}}"
        rf"(?!(?:{_MAIN_16}|{_AMEX})(?!\d))))"
        rf"{_groups(6, 4, mixed=False)}"
        r"|"
        # 19 digits: Visa, UnionPay, Maestro. One separator throughout, no line break, and
        # the last three digits do not start another grouped number, such as 123-45-6789
        rf"(?:4\d{{3}}|62\d{{2}}|{_MAESTRO})"
        r"(?:\d{15}|(?:(?: \d{4}){3} |(?:-\d{4}){3}-|(?:\.\d{4}){3}\.)\d{3}"
        r"(?![ \-.]\d{1,3}[ \-.]\d))"
        r"|"
        # UnionPay and Maestro: 17 or 18 digits
        rf"(?:62\d{{2}}|{_MAESTRO})\d{{13,14}}"
        r"|"
        # A number that shares its last groups with the card after it, as an order number
        # 6200 before a card does. Both are redacted when both are valid (see validate)
        rf"(?={_MORE_16}(?!\d)){_MORE}"
        rf"(?:(?:{_SEP}\d{{4}}){{2}}{_SEP}{_AMEX}|(?:{_SEP}\d{{4}}){{0,2}}{_SEP}{_MAIN_16})"
        r"|"
        # 16-digit cards: XXXX XXXX XXXX XXXX (Visa 4x, MC 5x and 2x, Discover 6x,
        # UnionPay 62, JCB 3528-3589, Maestro, RuPay 508[5-9], Elo, Troy 9792)
        rf"{_MAIN_16}|{_MORE_16}"
        r")"
        r"(?!\d)",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        digits = _STRIP.sub("", candidate)
        if not digits.isdigit():
            return False
        if len(digits) in (20, 24, 27, 28):
            # A number and the card that shares its last groups, 15 digits for Amex.
            size = 15 if len(digits) == 27 else 16
            return _luhn_valid(digits[:16]) and _luhn_valid(digits[-size:])
        if len(digits) not in range(13, 20):
            return False
        return _luhn_valid(digits)

    def normalize(self, candidate: str) -> str:
        return _STRIP.sub("", candidate)


register(CreditCardDetector())
