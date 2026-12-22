from __future__ import annotations

import re

from piigex.detectors import register
from piigex.detectors.base import Detector

# Tokens of other vendors with a distinctive prefix. The length floors keep
# identifiers such as npm_config_registry and hf_hub_download out. Bodies that may
# hold "_" or "-" and are not fixed-shape also need a digit or an upper-case letter.

_MIXED = r"(?=[a-z_-]{0,64}[A-Z0-9])"
_TOKENS = (
    # Hugging Face, with a digit or mixed case.
    r"(?:hf|api_org)_(?=[a-z]{0,64}[A-Z0-9])(?=[A-Z]{0,64}[a-z0-9])[A-Za-z0-9]{30,255}",
    r"npm_[A-Za-z0-9]{36,255}",
    r"pypi-AgE[A-Za-z0-9_-]{50,2048}",
    r"gsk_[A-Za-z0-9]{40,255}",  # Groq
    r"xai-[A-Za-z0-9_]{60,255}",
    r"pplx-[A-Za-z0-9]{40,255}",  # Perplexity
    r"r8_(?=[A-Za-z_-]{0,36}[0-9])[A-Za-z0-9_-]{37}",  # Replicate
    r"SG\.(?=[A-Za-z._-]{0,97}[0-9])[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{32,64}",  # SendGrid
    # Vault service, batch and recovery tokens, with an optional namespace.
    rf"hv[sbr]\.{_MIXED}[A-Za-z0-9_-]{{24,2048}}(?:\.[A-Za-z0-9]{{5}})?",
    r"do[opr]_v1_[a-f0-9]{64}",  # DigitalOcean
    r"dapi[a-f0-9]{32}(?:-[0-9]{1,2})?",  # Databricks
    rf"dckr_[po]at_{_MIXED}[A-Za-z0-9_-]{{20,255}}",  # Docker
    r"shp(?:at|ca|pa|ss|ua|tka|ctk)_[A-Fa-f0-9]{32,64}",  # Shopify
    r"lin_(?:api|oauth)_[A-Za-z0-9]{32,255}",  # Linear
    r"ntn_[A-Za-z0-9]{40,255}",  # Notion, and its older form
    r"secret_[A-Za-z0-9]{43}",
    r"sbp_(?:oauth_)?[a-z0-9]{40}",  # Supabase
    rf"sb_secret_{_MIXED}[A-Za-z0-9_-]{{20,255}}",
    r"tskey-(?:[a-z]{2,16}-)?[A-Za-z0-9]{6,64}-[A-Za-z0-9]{16,128}",  # Tailscale
    r"AGE-SECRET-KEY-(?:PQ-)?1[A-Z0-9]{58,128}",
    r"GOCSPX-[A-Za-z0-9_-]{20,64}",  # Google OAuth: client secret, access and refresh token
    r"ya29\.(?:[a-z]\.)?[A-Za-z0-9_-]{20,2048}",
    r"1//0[A-Za-z0-9_-]{40,255}",
    # Telegram: <bot id>:<secret>, after "bot" in an API URL.
    r"(?:bot)?[0-9]{6,12}(?::|%3A)A[A-Za-z0-9_-]{34}(?![_-])",
)


class VendorTokenDetector(Detector):
    name = "secrets_vendor_token"
    token = "SECRETS_VENDOR_TOKEN"
    region = "secrets"
    feasibility = "high"
    default_enabled = False

    pattern = re.compile(
        r"(?<![A-Za-z0-9_])(?:" + "|".join(_TOKENS) + r")(?![A-Za-z0-9])", re.ASCII
    )

    def validate(self, candidate: str) -> bool:
        return len(set(candidate[-16:])) > 1

    def normalize(self, candidate: str) -> str:
        return candidate


register(VendorTokenDetector())
