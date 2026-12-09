from __future__ import annotations

import re

from stdnum.ch import ssn as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector


class AhvDetector(Detector):
    name = "ch_ahv"
    token = "CH_AHV"
    region = "ch"
    feasibility = "high"
    default_enabled = True

    pattern = re.compile(
        r"(?<![A-Za-z0-9])756(?:\.\d{4}\.\d{4}\.\d{2}|\d{10})(?![A-Za-z0-9]|[.-]\d)",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(AhvDetector())
