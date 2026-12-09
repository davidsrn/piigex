from __future__ import annotations

import re

from stdnum.au import abn as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector


class AbnDetector(Detector):
    name = "au_abn"
    token = "AU_ABN"
    region = "au"
    feasibility = "high"
    default_enabled = True

    pattern = re.compile(
        r"(?<![A-Za-z0-9+])(?<!\d[ ])[1-9]\d[ ]\d{3}[ ]\d{3}[ ]\d{3}(?![A-Za-z0-9]|[ ]\d)",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(AbnDetector())
