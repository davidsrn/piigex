from __future__ import annotations

import re

from piigex.detectors import register
from piigex.detectors.base import Detector
from piigex.detectors.secrets._keys import KEY, QUALIFIER_GUARD, is_secret_key
from piigex.detectors.secrets._placeholder import is_placeholder, is_pure_placeholder

# KEY=value, KEY: value, "key": "value", 'key' => 'value' where the key names a
# credential. Only the value is redacted (value_group), so the key stays readable.
# A quoted value runs to its closing quote (or the end of the line when unclosed);
# an unquoted one to whitespace or a quote. Values are capped at 4096 characters.

_CODE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_.]*\((?:\)[;,]?)?"
    r"|[A-Za-z_][A-Za-z0-9_.]*\["
    r"|[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+\[[A-Za-z0-9_]+\][;,]?"
    r"|(?:process\.env|import\.meta\.env|os\.environ|config|settings|secrets|self|this|env|ENV)"
    r"\.[A-Za-z_][A-Za-z0-9_.]*[;,]?",
    re.ASCII,
)


class AssignmentDetector(Detector):
    name = "secrets_assignment"
    token = "SECRETS_ASSIGNMENT"
    region = "secrets"
    feasibility = "high"
    default_enabled = False
    value_group = "secrets_assignment_value"
    key_aware = True

    pattern = re.compile(
        r"(?<![A-Za-z0-9_.-])"
        + KEY
        + QUALIFIER_GUARD
        + r"\\?[\"']?[ \t]{0,8}(?:=>|:=|[:=])[ \t]{0,8}"
        r"(?P<secrets_assignment_quote>\\?[\"'])?"
        r"(?:(?i:bearer|basic|token)[ \t]{1,4})?"
        r"(?P<secrets_assignment_value>(?(secrets_assignment_quote)"
        r"(?:(?!(?P=secrets_assignment_quote))(?:[^\r\n\\]|\\[^\r\n])){4,4096}"
        r"|(?![^\s'\"]{4097})[^\s'\"]{3,4095}[^\s'\"\\]))"
        r"(?(secrets_assignment_quote)(?:(?P=secrets_assignment_quote)|(?=\r?\n|$))"
        r"|\\?(?![^\s'\"]))",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        if _CODE.fullmatch(candidate):
            return False
        if candidate.startswith("{") and candidate.endswith("}"):
            return False
        return not is_placeholder(candidate)

    def match_key(self, key: str) -> bool:
        return is_secret_key(key)

    def validate_keyed(self, value: str) -> bool:
        return not is_pure_placeholder(value)

    def normalize(self, candidate: str) -> str:
        return candidate


register(AssignmentDetector())
