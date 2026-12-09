from __future__ import annotations

import re

from stdnum.za import idnr as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector


class IdnrDetector(Detector):
    name = "za_idnr"
    token = "ZA_IDNR"
    region = "za"
    feasibility = "high"
    default_enabled = True

    pattern = re.compile(
        r"(?<![A-Za-z0-9+])(?<!\d[ ])\d{2}[01]\d[0-3]\d"
        r"(?:\d{7}|[ ]\d{4}[ ]\d{3}|[ ]\d{4}[ ]\d{2}[ ]\d)(?![A-Za-z0-9]|[ ]\d)",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(IdnrDetector())
