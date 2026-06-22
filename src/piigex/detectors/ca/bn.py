from __future__ import annotations

import re

from stdnum.ca import bn as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector

_STRIP = re.compile(r"[\s\-]")


class BnDetector(Detector):
    # stdnum.ca.bn: https://arthurdejong.org/python-stdnum/doc/1.20/stdnum.ca.bn
    # 9-digit root (conflicts with SIN in compact form) extended to 15 chars as
    # BN15: 9 digits + 2-letter program code + 4-digit reference number.
    # Only the BN15 form is matched by default; the distinctive suffix makes it
    # unambiguous without context keywords.
    name = "ca_bn"
    token = "CA_BN"
    region = "ca"
    feasibility = "medium"
    default_enabled = False

    pattern = re.compile(
        r"(?<![A-Za-z0-9])\d{9}[A-Z]{2}\d{4}(?![A-Za-z0-9])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(BnDetector())
