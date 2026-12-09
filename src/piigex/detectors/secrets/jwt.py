from __future__ import annotations

import base64
import binascii
import json
import re

from piigex.detectors import register
from piigex.detectors.base import Detector

# JSON Web Token (RFC 7519): base64url header.payload.signature. Header must decode
# to a JSON object with an "alg" key.


class JwtDetector(Detector):
    name = "secrets_jwt"
    token = "SECRETS_JWT"
    region = "secrets"
    feasibility = "high"
    default_enabled = False

    pattern = re.compile(
        r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,4096}\.eyJ[A-Za-z0-9_-]{5,8192}"
        r"\.[A-Za-z0-9_-]{10,4096}(?![A-Za-z0-9_-])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        head = candidate.split(".", 1)[0]
        try:
            raw = base64.urlsafe_b64decode(head + "=" * (-len(head) % 4))
            obj = json.loads(raw)
        except (binascii.Error, ValueError, RecursionError):
            return False
        return isinstance(obj, dict) and "alg" in obj

    def normalize(self, candidate: str) -> str:
        return candidate


register(JwtDetector())
