from __future__ import annotations

import re

# Shared placeholder filter for secrets_assignment and secrets_url_credentials.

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
        "password",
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
