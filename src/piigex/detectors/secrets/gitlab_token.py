from __future__ import annotations

import re

from piigex.detectors import register
from piigex.detectors.base import Detector

# GitLab tokens: glpat- (personal), gldt- (deploy), glrt- (runner), glptt- (pipeline
# trigger) + 20+ [A-Za-z0-9_-].


class GitlabTokenDetector(Detector):
    name = "secrets_gitlab_token"
    token = "SECRETS_GITLAB_TOKEN"
    region = "secrets"
    feasibility = "high"
    default_enabled = False

    pattern = re.compile(
        r"(?<![A-Za-z0-9_-])(?:glpat|gldt|glrt|glptt)-[A-Za-z0-9_-]{20,255}(?![A-Za-z0-9_-])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return True

    def normalize(self, candidate: str) -> str:
        return candidate


register(GitlabTokenDetector())
