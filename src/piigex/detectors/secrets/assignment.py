from __future__ import annotations

import re

from piigex.detectors import register
from piigex.detectors.base import Detector
from piigex.detectors.secrets._placeholder import is_placeholder

# KEY=value, KEY: value, "key": "value" where the key names a credential. Only the
# value is redacted (value_group), so the key stays readable.

_CODE = ("(", "[", "process.env.", ".env.", "os.environ", "getenv")


class AssignmentDetector(Detector):
    name = "secrets_assignment"
    token = "SECRETS_ASSIGNMENT"
    region = "secrets"
    feasibility = "high"
    default_enabled = False
    value_group = "secrets_assignment_value"

    pattern = re.compile(
        r"(?<![A-Za-z0-9_.-])(?!(?:OLD)?PWD\b)[A-Za-z0-9_.-]{0,64}?"
        r"(?i:passw(?:or)?d|pwd|secret|token(?!s|i[sz]e)|api[_-]?key|access[_-]?key"
        r"|private[_-]?key|auth(?!or(?!i[sz]))|credential)"
        r"[A-Za-z0-9_.-]{0,64}\\?[\"']?[ \t]{0,8}[:=][ \t]{0,8}\\?[\"']?"
        r"(?:(?i:bearer|basic|token)[ \t]{1,4})?"
        r"(?P<secrets_assignment_value>[^\s'\"]{5,511}[^\s'\"\\])\\?(?![^\s'\"])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        if any(c in candidate for c in _CODE):
            return False
        if candidate.startswith("{") and candidate.endswith("}"):
            return False
        return not is_placeholder(candidate)

    def normalize(self, candidate: str) -> str:
        return candidate


register(AssignmentDetector())
