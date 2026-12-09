from __future__ import annotations

import re

from stdnum.au import tfn as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector


class TfnDetector(Detector):
    name = "au_tfn"
    token = "AU_TFN"
    region = "au"
    feasibility = "medium"
    default_enabled = False

    pattern = re.compile(
        r"(?<![A-Za-z0-9])(?<!\d[ ])(?:\d{3}[ ]\d{3}[ ]\d{3}|\d{8,9})(?![A-Za-z0-9]|[ ]\d)",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(TfnDetector())
