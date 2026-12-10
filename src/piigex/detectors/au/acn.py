from __future__ import annotations

import re

from stdnum.au import acn as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector


class AcnDetector(Detector):
    name = "au_acn"
    token = "AU_ACN"
    region = "au"
    feasibility = "medium"
    default_enabled = False

    pattern = re.compile(
        r"(?<![A-Za-z0-9])(?<!\d[ ])(?:\d{3}[ ]\d{3}[ ]\d{3}|\d{9})(?![A-Za-z0-9]|[ ]\d)",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(AcnDetector())
