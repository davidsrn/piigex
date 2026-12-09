from __future__ import annotations

import re

from stdnum.br import cpf as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector


class CpfDetector(Detector):
    name = "br_cpf"
    token = "BR_CPF"
    region = "br"
    feasibility = "high"
    default_enabled = True

    pattern = re.compile(
        r"(?<![A-Za-z0-9])(?<!\d\.)(?<!\d-)"
        r"(?:\d{3}\.\d{3}\.\d{3}|\d{9})-\d{2}(?![A-Za-z0-9])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(CpfDetector())
