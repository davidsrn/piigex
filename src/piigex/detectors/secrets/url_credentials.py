from __future__ import annotations

import re

from piigex.detectors import register
from piigex.detectors.base import Detector
from piigex.detectors.secrets._placeholder import is_placeholder

# user:password in a URL userinfo (scheme://user:password@host). Only the userinfo
# is matched, so the scheme and host stay readable. The user may be empty, and the
# password runs to the last "@" before the path, so an unencoded "@" stays covered.


class UrlCredentialsDetector(Detector):
    name = "secrets_url_credentials"
    token = "SECRETS_URL_CREDENTIALS"
    region = "secrets"
    feasibility = "high"
    default_enabled = False

    pattern = re.compile(r"(?<=://)[^\s/:@]{0,256}:[^\s/?#]{1,256}(?=@)", re.ASCII)

    def validate(self, candidate: str) -> bool:
        password = candidate.split(":", 1)[1]
        return password.lower() != "password" and not is_placeholder(password)

    def normalize(self, candidate: str) -> str:
        return candidate


register(UrlCredentialsDetector())
