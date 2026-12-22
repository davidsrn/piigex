from __future__ import annotations

import re

from piigex.detectors import register
from piigex.detectors.base import Detector

# Stripe secret (sk_) and restricted (rk_) keys, live or test. Publishable pk_ keys
# are public by design and not matched. Webhook signing secrets are whsec_ + base64.


class StripeKeyDetector(Detector):
    name = "secrets_stripe_key"
    token = "SECRETS_STRIPE_KEY"
    region = "secrets"
    feasibility = "high"
    default_enabled = False

    pattern = re.compile(
        r"(?<![A-Za-z0-9_])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,255}(?![A-Za-z0-9_])"
        r"|(?<![A-Za-z0-9_])whsec_[A-Za-z0-9+/]{24,255}={0,2}(?![A-Za-z0-9_+/=])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return True

    def normalize(self, candidate: str) -> str:
        return candidate


register(StripeKeyDetector())
