from __future__ import annotations

import re

from stdnum.in_ import pan as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector


class PanDetector(Detector):
    name = "in_pan"
    token = "IN_PAN"
    region = "in"
    feasibility = "high"
    default_enabled = True

    pattern = re.compile(
        r"(?<![A-Za-z0-9])[A-Z]{3}[ABCFGHJKLPT][A-Z]\d{4}[A-Z](?![A-Za-z0-9])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(PanDetector())
