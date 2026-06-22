from __future__ import annotations

import re

from stdnum.ca import bc_phn as _stdnum

from piigex.detectors import register
from piigex.detectors.base import Detector


class BcPhnDetector(Detector):
    # stdnum.ca.bc_phn: https://arthurdejong.org/python-stdnum/doc/1.20/stdnum.ca.bc_phn
    # BC Personal Health Number: 10 digits, first digit always 9, MOD-11 check.
    # Formatted as NNNN NNN NNN. Province-specific (British Columbia only).
    name = "ca_bc_phn"
    token = "CA_BC_PHN"
    region = "ca"
    feasibility = "medium"
    default_enabled = False

    pattern = re.compile(
        r"(?<![A-Za-z0-9])(?:9\d{3}[ ]?\d{3}[ ]?\d{3}|9\d{9})(?![A-Za-z0-9])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(BcPhnDetector())
