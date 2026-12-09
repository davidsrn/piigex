from __future__ import annotations

import datetime
import re

from stdnum.kr import rrn as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector

_RANDOM_SINCE = datetime.date(2020, 10, 1)
_RANDOM_SHAPE = re.compile(r"\d{6}-[3478]\d{6}", re.ASCII)


def _random_era(candidate: str) -> bool:
    if not _RANDOM_SHAPE.fullmatch(candidate):
        return False
    try:
        born = datetime.date(2000 + int(candidate[0:2]), int(candidate[2:4]), int(candidate[4:6]))
    except ValueError:
        return False
    return _RANDOM_SINCE <= born <= datetime.date.today()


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
        if _stdnum.is_valid(candidate, allow_future=False):
            return True
        return _random_era(candidate)

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(RrnDetector())
