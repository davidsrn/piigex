from __future__ import annotations

import re

from stdnum.no import mva as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector


class MvaDetector(Detector):
    name = "no_mva"
    token = "NO_MVA"
    region = "no"
    feasibility = "high"
    default_enabled = True

    pattern = re.compile(
        r"(?<![A-Za-z0-9])(?:NO[ ]?)?[89]\d{2}[ ]?\d{3}[ ]?\d{3}[ ]?MVA(?![A-Za-z0-9])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(MvaDetector())
