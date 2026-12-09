from __future__ import annotations

import re

from stdnum.mx import rfc as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector


class RfcDetector(Detector):
    name = "mx_rfc"
    token = "MX_RFC"
    region = "mx"
    feasibility = "high"
    default_enabled = True

    pattern = re.compile(
        r"(?<![A-Za-z0-9&Ñ])[A-Z&Ñ]{3,4}"
        r"(?:\d{6}[0-9A-Z]{3}|-\d{6}-[0-9A-Z]{3}|[ ]\d{6}[ ][0-9A-Z]{3})(?![A-Za-z0-9])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate, validate_check_digits=True))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(RfcDetector())
