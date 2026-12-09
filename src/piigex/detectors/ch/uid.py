from __future__ import annotations

import re

from stdnum.ch import uid as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector


class UidDetector(Detector):
    name = "ch_uid"
    token = "CH_UID"
    region = "ch"
    feasibility = "high"
    default_enabled = True

    pattern = re.compile(
        r"(?<![A-Za-z0-9])CHE[- ]?\d{3}\.?\d{3}\.?\d{3}(?![A-Za-z0-9])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(UidDetector())
