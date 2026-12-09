from __future__ import annotations

import re

from stdnum.mx import curp as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector


class CurpDetector(Detector):
    name = "mx_curp"
    token = "MX_CURP"
    region = "mx"
    feasibility = "high"
    default_enabled = True

    pattern = re.compile(
        r"(?<![A-Za-z0-9])[A-Z]{4}\d{6}[HM][A-Z]{5}[0-9A-Z]\d(?![A-Za-z0-9])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(CurpDetector())
