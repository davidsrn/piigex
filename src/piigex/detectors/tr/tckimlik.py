from __future__ import annotations

import re

from stdnum.tr import tckimlik as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector


class TckimlikDetector(Detector):
    name = "tr_tckimlik"
    token = "TR_TCKIMLIK"
    region = "tr"
    feasibility = "high"
    default_enabled = True
    context = ("tc kimlik", "t c kimlik", "tckn", "kimlik no", "kimlik numarası", "kimlik numarasi")

    pattern = re.compile(
        r"(?<![A-Za-z0-9+])[1-9]\d{10}(?![A-Za-z0-9])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(TckimlikDetector())
