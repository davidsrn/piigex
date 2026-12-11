from __future__ import annotations

import re
import unicodedata

from piigex.detectors import register
from piigex.detectors.base import Detector

# Latin letters (Latin-1, Latin Extended-A and B, Latin Extended Additional) and
# combining marks, so accented and NFD spellings match; other scripts do not.
_LAT = r"A-Za-z\u00c0-\u00d6\u00d8-\u00f6\u00f8-\u024f\u1e00-\u1eff"
_MARK = r"\u0300-\u036f"
_LOCAL = rf"[0-9._%+\-{_LAT}{_MARK}]"
_CH = rf"[0-9{_LAT}{_MARK}]"
_LABEL = rf"{_CH}(?:[0-9\-{_LAT}{_MARK}]{{0,61}}{_CH})?"


class EmailDetector(Detector):
    # Email addresses per RFC 5321 practical approximation, with "%40" for "@".
    # https://tools.ietf.org/html/rfc5321
    name = "intl_email"
    token = "EMAIL"
    region = "intl"
    feasibility = "high"
    default_enabled = True

    pattern = re.compile(
        r"(?<![A-Za-z0-9._%+\-])"
        r"(?!git@(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org|ssh\.dev\.azure\.com)"
        r"[:/][A-Za-z0-9_~.-])"
        rf"{_LOCAL}{{1,64}}"
        r"(?:@|%40)"
        rf"{_LABEL}(?:\.{_LABEL})*"
        r"\.(?:[Xx][Nn]--[A-Za-z0-9\-]{1,59}|[A-Za-z]{2,63})",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        if len(candidate) > 254:
            return False
        local, at, domain = candidate.partition("@")
        if not at:
            local, at, domain = candidate.partition("%40")
        return bool(at) and 1 <= len(local) <= 64 and "." in domain

    def normalize(self, candidate: str) -> str:
        value = unicodedata.normalize("NFC", candidate).lower()
        return value if "@" in value else value.replace("%40", "@", 1)


register(EmailDetector())
