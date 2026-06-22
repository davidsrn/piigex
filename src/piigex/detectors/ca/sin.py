from __future__ import annotations

import re

from stdnum.ca import sin as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector


class SinDetector(Detector):
    # stdnum.ca.sin: https://arthurdejong.org/python-stdnum/doc/1.20/stdnum.ca.sin
    # Nine digits; Luhn check. First digit 0 not issued; 8 reserved; 9 = temporary resident.
    # Formatted as NNN-NNN-NNN (distinct from US SSN NNN-NN-NNNN).
    # Compact 9-digit form omitted: shares the 9-digit Luhn shape with fr_siren and others.
    # Only the formatted NNN-NNN-NNN form is distinctive enough to match unambiguously.
    name = "ca_sin"
    token = "CA_SIN"
    region = "ca"
    feasibility = "high"
    default_enabled = True

    pattern = re.compile(
        r"(?<![A-Za-z0-9])[1-79]\d{2}-\d{3}-\d{3}(?![A-Za-z0-9])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(SinDetector())
