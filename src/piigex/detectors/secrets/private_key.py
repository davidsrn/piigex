from __future__ import annotations

import re

from piigex.detectors import register
from piigex.detectors.base import Detector

# PEM private key block (RSA, EC, DSA, OPENSSH, ENCRYPTED, PKCS#8) or PGP PRIVATE KEY
# BLOCK. The body accepts literal "\n" escapes (undecoded JSON) and stops at a nested
# BEGIN line. A block cut off before its END line matches the BEGIN line plus the
# base64 lines that follow it, up to the first line that is not base64.

_FULL = re.compile(
    r"-----BEGIN ((?:[A-Z0-9]+ ){0,3})PRIVATE KEY( BLOCK)?-----.*"
    r"-----END ((?:[A-Z0-9]+ ){0,3})PRIVATE KEY( BLOCK)?-----",
    re.ASCII | re.DOTALL,
)
_B64 = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")


class PrivateKeyDetector(Detector):
    name = "secrets_private_key"
    token = "SECRETS_PRIVATE_KEY"
    region = "secrets"
    feasibility = "high"
    default_enabled = False

    pattern = re.compile(
        r"-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----"
        r"(?:(?:[A-Za-z0-9+/=\s:,.()@\\]|-(?!----BEGIN )){0,16384}?"
        r"-----END (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----"
        r"|(?:(?:\r?\n|(?:\\r)?\\n)[A-Za-z0-9+/=]{1,128}(?![^\r\n\\\"'])){1,256})",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        m = _FULL.fullmatch(candidate)
        if m is not None:
            return m.group(1, 2) == m.group(3, 4)
        body = candidate[candidate.index("-----", 11) + 5 :]
        body = body.replace("\\r", "").replace("\\n", "")
        return sum(c in _B64 for c in body) >= 64

    def normalize(self, candidate: str) -> str:
        return candidate


register(PrivateKeyDetector())
