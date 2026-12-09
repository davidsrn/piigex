from __future__ import annotations

import re

from stdnum.ar import cuit as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector


class CuitDetector(Detector):
    name = "ar_cuit"
    token = "AR_CUIT"
    region = "ar"
    feasibility = "high"
    default_enabled = True

    pattern = re.compile(
        r"(?<![A-Za-z0-9])(?:2[0347]|3[034]|5[015])-\d{8}-\d(?![A-Za-z0-9])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(CuitDetector())
