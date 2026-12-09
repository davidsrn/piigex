from __future__ import annotations

import re

from stdnum.kr import rrn as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector


class RrnDetector(Detector):
    name = "kr_rrn"
    token = "KR_RRN"
    region = "kr"
    feasibility = "high"
    default_enabled = True

    pattern = re.compile(
        r"(?<![A-Za-z0-9])(?<!\d-)\d{2}[01]\d[0-3]\d-\d{7}(?![A-Za-z0-9])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate, allow_future=False))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(RrnDetector())
