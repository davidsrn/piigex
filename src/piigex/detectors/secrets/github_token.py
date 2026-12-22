from __future__ import annotations

import re

from piigex.detectors import register
from piigex.detectors.base import Detector

# GitHub tokens: gh[pousr]_ + 36+ alnum (classic, OAuth, user, server, refresh) or
# github_pat_ + 22+ [A-Za-z0-9_] (fine-grained personal access token). App installation
# tokens are ghs_<app id>_<JWT> since 2026; the same form is accepted for the other
# prefixes, and for a token cut off inside the JWT.


class GithubTokenDetector(Detector):
    name = "secrets_github_token"
    token = "SECRETS_GITHUB_TOKEN"
    region = "secrets"
    feasibility = "high"
    default_enabled = False

    pattern = re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?:(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})(?![A-Za-z0-9_])"
        r"|gh[pousr]_[A-Za-z0-9]{1,20}_eyJ[A-Za-z0-9_-]{5,4096}(?:\.[A-Za-z0-9_-]{1,8192}){0,2}"
        r"(?![A-Za-z0-9_-]))",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return True

    def normalize(self, candidate: str) -> str:
        return candidate


register(GithubTokenDetector())
