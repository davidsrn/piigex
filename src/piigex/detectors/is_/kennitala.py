from __future__ import annotations

import re

from stdnum.is_ import kennitala as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector


class KennitalaDetector(Detector):
    name = "is_kennitala"
    token = "IS_KENNITALA"
    region = "is"
    feasibility = "high"
    default_enabled = True
    context = ("kennitala",)

    pattern = re.compile(
        r"(?<!\d)[0-7]\d[01]\d{3}-\d{3}[09](?!\d)",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(KennitalaDetector())
