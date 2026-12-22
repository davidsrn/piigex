from __future__ import annotations

import re

# Shared placeholder filter for secrets_assignment, secrets_cli_password and
# secrets_url_credentials.
# "password" is a placeholder only in a URL (user:password@host).

_WORDS = frozenset(
    {
        "null",
        "none",
        "nil",
        "true",
        "false",
        "undefined",
        "changeme",
        "redacted",
        "secret",
        "bearer",
        "basic",
    }
)
_VAR = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%", re.ASCII)


def is_placeholder(value: str) -> bool:
    low = value.lower()
    if low in _WORDS or len(set(value)) == 1:
        return True
    if "***" in value or "{{" in value or value.startswith("${"):
        return True
    if value.startswith("<") and value.endswith(">"):
        return True
    if _VAR.fullmatch(value):
        return True
    letters = re.sub(r"[^a-z0-9]", "", low)
    return letters != "" and set(letters) == {"x"}


_PURE = re.compile(
    r"\$\{[^{}]*\}|\{\{.*\}\}|<[^<>]*>|%\([^()]*\)s|\$[A-Za-z_][A-Za-z0-9_]*"
    r"|%[A-Za-z_][A-Za-z0-9_]*%|[*xX_.\- ]+",
    re.ASCII | re.DOTALL,
)


def is_pure_placeholder(value: str) -> bool:
    # Looser than is_placeholder: used where the key already says "secret", so only
    # values that are nothing but a template or a mask are kept.
    s = value.strip()
    return not s or s.lower() in _WORDS or len(set(s)) == 1 or _PURE.fullmatch(s) is not None
