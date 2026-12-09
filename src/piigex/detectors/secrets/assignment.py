from __future__ import annotations

import re

from piigex.detectors import register
from piigex.detectors.base import Detector
from piigex.detectors.secrets._keys import KEYWORD
from piigex.detectors.secrets._placeholder import is_placeholder

# KEY=value, KEY: value, "key": "value", 'key' => 'value' where the key names a
# credential. Only the value is redacted (value_group), so the key stays readable.
# A quoted value runs to its closing quote; an unquoted one to whitespace or a quote.

_CODE = re.compile(
    r"getenv\(|os\.environ|process\.env\.|import\.meta\.env\.|ENV\[|System\.getenv"
    r"|(?:secrets|config)\.[A-Za-z_][A-Za-z0-9_.]*[(\[]|^[A-Za-z_][A-Za-z_.]*\(",
    re.ASCII,
)


class AssignmentDetector(Detector):
    name = "secrets_assignment"
    token = "SECRETS_ASSIGNMENT"
    region = "secrets"
    feasibility = "high"
    default_enabled = False
    value_group = "secrets_assignment_value"

    pattern = re.compile(
        r"(?<![A-Za-z0-9_.-])(?!(?:OLD)?PWD\b)[A-Za-z0-9_.-]{0,64}?"
        + KEYWORD
        + r"[A-Za-z0-9_.-]{0,64}\\?[\"']?[ \t]{0,8}(?:=>|:=|[:=])[ \t]{0,8}"
        r"(?P<secrets_assignment_quote>\\?[\"'])?"
        r"(?:(?i:bearer|basic|token)[ \t]{1,4})?"
        r"(?P<secrets_assignment_value>(?(secrets_assignment_quote)"
        r"(?:(?!(?P=secrets_assignment_quote))(?:[^\n\\]|\\[^\n])){4,512}"
        r"|(?![^\s'\"]{513})[^\s'\"]{3,511}[^\s'\"\\]))"
        r"(?(secrets_assignment_quote)(?P=secrets_assignment_quote)|\\?(?![^\s'\"]))",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        if _CODE.search(candidate):
            return False
        if candidate.startswith("{") and candidate.endswith("}"):
            return False
        return not is_placeholder(candidate)

    def normalize(self, candidate: str) -> str:
        return candidate


register(AssignmentDetector())
