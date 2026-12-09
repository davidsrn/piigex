from __future__ import annotations

import re

from piigex.detectors import register
from piigex.detectors.base import Detector

# Google API key: AIza + exactly 35 [0-9A-Za-z_-].


class GoogleApiKeyDetector(Detector):
    name = "secrets_google_api_key"
    token = "SECRETS_GOOGLE_API_KEY"
    region = "secrets"
    feasibility = "high"
    default_enabled = False

    pattern = re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])", re.ASCII)

    def validate(self, candidate: str) -> bool:
        return True

    def normalize(self, candidate: str) -> str:
        return candidate


register(GoogleApiKeyDetector())
