from __future__ import annotations

import re

from piigex.detectors import register
from piigex.detectors.base import Detector

# PEM private key block (RSA, EC, DSA, OPENSSH, ENCRYPTED, PKCS#8). The body also
# accepts literal "\n" escapes (undecoded JSON) and stops at a nested BEGIN line.

_LABELS = re.compile(
    r"-----BEGIN ((?:[A-Z0-9]+ ){0,3})PRIVATE KEY-----.*"
    r"-----END ((?:[A-Z0-9]+ ){0,3})PRIVATE KEY-----",
    re.ASCII | re.DOTALL,
)


class PrivateKeyDetector(Detector):
    name = "secrets_private_key"
    token = "SECRETS_PRIVATE_KEY"
    region = "secrets"
    feasibility = "high"
    default_enabled = False

    pattern = re.compile(
        r"-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY-----"
        r"(?:[A-Za-z0-9+/=\s:,.\\]|-(?!----BEGIN )){0,16384}?"
        r"-----END (?:[A-Z0-9]+ ){0,3}PRIVATE KEY-----",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        m = _LABELS.fullmatch(candidate)
        return m is not None and m.group(1) == m.group(2)

    def normalize(self, candidate: str) -> str:
        return candidate


register(PrivateKeyDetector())
