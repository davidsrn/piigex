from __future__ import annotations

import re

from stdnum.il import idnr as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector


class IdnrDetector(Detector):
    name = "il_idnr"
    token = "IL_IDNR"
    region = "il"
    feasibility = "medium"
    default_enabled = False

    pattern = re.compile(
        r"(?<![A-Za-z0-9+])(?<!\d-)(?:\d{9}|\d{8}-\d)(?![A-Za-z0-9])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(IdnrDetector())
