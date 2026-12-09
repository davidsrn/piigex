from __future__ import annotations

import re

from stdnum.cl import rut as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector


class RutDetector(Detector):
    name = "cl_rut"
    token = "CL_RUT"
    region = "cl"
    feasibility = "high"
    default_enabled = True

    pattern = re.compile(
        r"(?<![A-Za-z0-9])(?<!\d\.)(?<!\d-)"
        r"(?:[1-9]\d?\.\d{3}\.\d{3}|[1-9]\d{7})-[0-9Kk](?![A-Za-z0-9])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(RutDetector())
