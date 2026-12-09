from __future__ import annotations

import re

from stdnum.lv import pvn as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector

# stdnum.lv.pvn: https://arthurdejong.org/python-stdnum/doc/1.20/stdnum.lv.pvn
# Personas kods, written DDMMYY-CNNNN (C = century digit), or 32NNNN-NNNNN since 2017.
# Only the hyphenated form is matched; the bare 11 digits overlap ee_ik, lt_asmens and pl_pesel.
_STRIP = re.compile(r"[\s\-]")


class LvPkDetector(Detector):
    name = "lv_pk"
    token = "LV_PK"
    region = "lv"
    feasibility = "high"
    default_enabled = True

    pattern = re.compile(r"(?<![\d-])[0-3]\d{5}-\d{5}(?![\d-])", re.ASCII)

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate))

    def normalize(self, candidate: str) -> str:
        return _STRIP.sub("", candidate)


register(LvPkDetector())
