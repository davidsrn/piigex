from __future__ import annotations

import re

from piigex.detectors import register
from piigex.detectors.base import Detector

# Anthropic keys: sk-ant-(api|admin|oat)NN- + 20+ [A-Za-z0-9_-].


class AnthropicKeyDetector(Detector):
    name = "secrets_anthropic_key"
    token = "SECRETS_ANTHROPIC_KEY"
    region = "secrets"
    feasibility = "high"
    default_enabled = False

    pattern = re.compile(
        r"(?<![A-Za-z0-9_-])sk-ant-(?:api|admin|oat)\d{2}-[A-Za-z0-9_-]{20,255}"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return True

    def normalize(self, candidate: str) -> str:
        return candidate


register(AnthropicKeyDetector())
