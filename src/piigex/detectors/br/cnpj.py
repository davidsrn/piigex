from __future__ import annotations

import re

from stdnum.br import cnpj as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector


class CnpjDetector(Detector):
    name = "br_cnpj"
    token = "BR_CNPJ"
    region = "br"
    feasibility = "high"
    default_enabled = True

    pattern = re.compile(
        r"(?<![A-Za-z0-9])(?<![A-Z0-9]\.)[0-9A-Z]{2}\.[0-9A-Z]{3}\.[0-9A-Z]{3}/[0-9A-Z]{4}-\d{2}(?![A-Za-z0-9])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(CnpjDetector())
