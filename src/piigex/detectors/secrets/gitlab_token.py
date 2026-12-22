from __future__ import annotations

import re

from piigex.detectors import register
from piigex.detectors.base import Detector

# GitLab tokens: a documented prefix such as glpat- (personal), gldt- (deploy), glrt-
# (runner), glptt- (pipeline trigger) or glcbt- (CI job) + 20+ [A-Za-z0-9_-]. Routable
# tokens add .<length and checksum> or .<version>.<length and checksum>, CI job and
# stateless tokens are a JWT, and IAM tokens have two parts. An instance may put its own
# prefix and a dash in front. "glimt" is also a Danish word, so its body has no dash.


class GitlabTokenDetector(Detector):
    name = "secrets_gitlab_token"
    token = "SECRETS_GITLAB_TOKEN"
    region = "secrets"
    feasibility = "high"
    default_enabled = False

    pattern = re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?:gl(?:pat|dt|rtr?|ptt|cbt|jsrt|ft|agent|wt|soat|ffct|hcat|rct|sat|iam(?:at|rt|ac))"
        r"|gloas|glimt(?=-[A-Za-z0-9]{20}))-[A-Za-z0-9_-]{20,1024}"
        r"(?:\.eyJ[A-Za-z0-9_-]{5,4096}\.[A-Za-z0-9_-]{10,4096}|\.[A-Za-z0-9_-]{43}"
        r"|\.[0-9a-z]{2}\.[0-9a-z]{7,16}|\.[0-9a-z]{9})?(?![A-Za-z0-9_-])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return True

    def normalize(self, candidate: str) -> str:
        return candidate


register(GitlabTokenDetector())
