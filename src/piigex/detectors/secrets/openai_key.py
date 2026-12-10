from __future__ import annotations

import re

from piigex.detectors import register
from piigex.detectors.base import Detector

# OpenAI keys: sk- (optionally proj-, svcacct-, admin-) + 20+ [A-Za-z0-9_-].
# sk-ant- belongs to Anthropic. Requiring a digit skips kebab-case words like sk-foo-bar.


class OpenaiKeyDetector(Detector):
    name = "secrets_openai_key"
    token = "SECRETS_OPENAI_KEY"
    region = "secrets"
    feasibility = "high"
    default_enabled = False

    pattern = re.compile(
        r"(?<![A-Za-z0-9_-])sk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,255}"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return any(c.isdigit() for c in candidate)

    def normalize(self, candidate: str) -> str:
        return candidate


register(OpenaiKeyDetector())
