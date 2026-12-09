from __future__ import annotations

import re

from stdnum.in_ import aadhaar as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector


class AadhaarDetector(Detector):
    name = "in_aadhaar"
    token = "IN_AADHAAR"
    region = "in"
    feasibility = "high"
    default_enabled = True

    pattern = re.compile(
        r"(?<![A-Za-z0-9+])(?<!\d[ -])[2-9]\d{3}(?:[ ]\d{4}[ ]\d{4}|-\d{4}-\d{4})"
        r"(?![A-Za-z0-9]|[ -]\d)",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(AadhaarDetector())
