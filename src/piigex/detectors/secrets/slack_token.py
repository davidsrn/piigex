from __future__ import annotations

import re

from piigex.detectors import register
from piigex.detectors.base import Detector

# Slack tokens xox[abposr]- + 10+ [A-Za-z0-9-], and incoming webhook URLs
# https://hooks.slack.com/services/T.../B.../<secret>.


class SlackTokenDetector(Detector):
    name = "secrets_slack_token"
    token = "SECRETS_SLACK_TOKEN"
    region = "secrets"
    feasibility = "high"
    default_enabled = False

    pattern = re.compile(
        r"(?<![A-Za-z0-9_-])xox[abposr]-[A-Za-z0-9-]{10,255}(?![A-Za-z0-9-])"
        r"|(?<![A-Za-z0-9])https://hooks\.slack\.com/services/"
        r"T[A-Z0-9]{1,32}/B[A-Z0-9]{1,32}/[A-Za-z0-9]{1,128}(?![A-Za-z0-9])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return True

    def normalize(self, candidate: str) -> str:
        return candidate


register(SlackTokenDetector())
