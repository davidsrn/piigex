from __future__ import annotations

import re

from piigex.detectors import register
from piigex.detectors.base import Detector

# AWS access key ID: 4-letter prefix (AKIA long-term, ASIA STS, ABIA, ACCA) + 16 [A-Z0-9].


class AwsAccessKeyDetector(Detector):
    name = "secrets_aws_access_key"
    token = "SECRETS_AWS_ACCESS_KEY"
    region = "secrets"
    feasibility = "high"
    default_enabled = False

    pattern = re.compile(
        r"(?<![A-Za-z0-9])(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}(?![A-Za-z0-9])", re.ASCII
    )

    def validate(self, candidate: str) -> bool:
        return len(set(candidate[4:])) > 1

    def normalize(self, candidate: str) -> str:
        return candidate


register(AwsAccessKeyDetector())
