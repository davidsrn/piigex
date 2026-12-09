from __future__ import annotations

import re

from stdnum.cn import ric as _stdnum
from stdnum.exceptions import ValidationError

from piigex.detectors import register
from piigex.detectors.base import Detector


class RicDetector(Detector):
    name = "cn_ric"
    token = "CN_RIC"
    region = "cn"
    feasibility = "high"
    default_enabled = True

    pattern = re.compile(
        r"(?<![A-Za-z0-9+])\d{17}[0-9Xx](?![A-Za-z0-9])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        try:
            return bool(_stdnum.validate(candidate))
        except (ValidationError, KeyError):
            return False

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(RicDetector())
