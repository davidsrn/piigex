from __future__ import annotations

from piigex.detectors.secrets._keys import is_secret_key

__all__ = ["SECRET_DETECTORS", "is_secret_key"]

SECRET_DETECTORS: tuple[str, ...] = (
    "secrets_anthropic_key",
    "secrets_assignment",
    "secrets_aws_access_key",
    "secrets_cli_password",
    "secrets_github_token",
    "secrets_gitlab_token",
    "secrets_google_api_key",
    "secrets_jwt",
    "secrets_openai_key",
    "secrets_private_key",
    "secrets_slack_token",
    "secrets_stripe_key",
    "secrets_url_credentials",
    "secrets_vendor_token",
)
