from __future__ import annotations

import re

from stdnum.no import fodselsnummer as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector


class FodselsnummerDetector(Detector):
    name = "no_fodselsnummer"
    token = "NO_FODSELSNUMMER"
    region = "no"
    feasibility = "high"
    default_enabled = True

    pattern = re.compile(
        r"(?<![\d-])[0-7]\d[0145]\d{3}[ -]?\d{5}(?![\d-])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(FodselsnummerDetector())
