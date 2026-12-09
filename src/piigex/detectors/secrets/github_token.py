from __future__ import annotations

import re

from piigex.detectors import register
from piigex.detectors.base import Detector

# GitHub tokens: gh[pousr]_ + 36+ alnum (classic, OAuth, user, server, refresh) or
# github_pat_ + 22+ [A-Za-z0-9_] (fine-grained personal access token).


class GithubTokenDetector(Detector):
    name = "secrets_github_token"
    token = "SECRETS_GITHUB_TOKEN"
    region = "secrets"
    feasibility = "high"
    default_enabled = False

    pattern = re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return True

    def normalize(self, candidate: str) -> str:
        return candidate


register(GithubTokenDetector())
