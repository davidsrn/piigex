from __future__ import annotations

import re

from stdnum.no import orgnr as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector


class OrgnrDetector(Detector):
    name = "no_orgnr"
    token = "NO_ORGNR"
    region = "no"
    feasibility = "medium"
    default_enabled = False

    pattern = re.compile(
        r"(?<![A-Za-z0-9])(?:[89]\d{2}[ ]\d{3}[ ]\d{3}|[89]\d{8})(?![A-Za-z0-9])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(OrgnrDetector())
