from __future__ import annotations

import re

from stdnum import iban as _stdnum_iban

from piigex.detectors import register
from piigex.detectors.base import Detector

_SEPS = re.compile(r"[\s\-.]")
_LB = r"[ \t]{0,8}(?:\r\n|\r|\n)[ \t]{0,8}"


def _form(country: str, ch: str) -> str:
    # Compact; space groups with one line break in one gap; groups all split by
    # spaces, all by "-" or all by ".".
    g4 = f"{ch}{{4}}"
    tail = f"(?:[ ]{ch}{{1,4}})?"
    broken = [
        f"(?:[ ]{g4}){{{i}}}{_LB}{g4}(?:[ ]{g4}){{{max(0, 1 - i)},{6 - i}}}{tail}" for i in range(7)
    ]
    broken.append(f"(?:[ ]{g4}){{2,7}}{_LB}{ch}{{1,4}}")
    grouped = [f"(?:{s}{g4}){{2,7}}(?:{s}{ch}{{1,4}})?" for s in ("[ ]", "-", r"\.")]
    return f"{country}{{2}}[0-9]{{2}}(?:{ch}{{11,30}}|" + "|".join(broken + grouped) + ")"


class IbanDetector(Detector):
    # stdnum.iban: https://arthurdejong.org/python-stdnum/doc/1.20/stdnum.iban
    name = "intl_iban"
    token = "IBAN"
    region = "intl"
    feasibility = "high"
    default_enabled = True
    _retreat_seps = " \t-.\r\n"

    pattern = re.compile(
        r"(?<![A-Za-z0-9])"
        rf"(?:{_form('[A-Z]', '[A-Z0-9]')}|{_form('[a-z]', '[a-z0-9]')})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum_iban.is_valid(_SEPS.sub("", candidate)))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum_iban.compact(_SEPS.sub("", candidate)))


register(IbanDetector())
