from __future__ import annotations

import re

# Key names that mark a credential, shared by secrets_assignment (raw text) and the
# key-aware clean_json/scan_json path. Keywords count only as whole word segments
# (split on _ - . and camelCase), so DB_PASS and redisPass match but passport,
# secretary and max_tokens do not. A key whose last segment is a qualifier such as
# count or type (token_count, auth_type) is not a credential.

_BEFORE = r"(?:(?<![A-Za-z0-9])|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z]))"
_AFTER = r"(?:(?![A-Za-z])|(?<=[a-z])(?=[A-Z]))"
_WORDS = (
    r"(?i:passw(?:or)?ds?|pwd|pass|secrets?|token|api[_.-]?keys?|access[_.-]?keys?"
    r"|private[_.-]?keys?|authorization|auth|credentials?|pin)"
)
KEYWORD = _BEFORE + _WORDS + _AFTER

_QUALIFIERS = (
    "count",
    "counts",
    "limit",
    "length",
    "len",
    "size",
    "max",
    "min",
    "type",
    "kind",
    "usage",
    "used",
    "expiry",
    "expires",
    "ttl",
    "url",
)
QUALIFIER_GUARD = "".join(
    rf"(?<![_.-](?i:{q}))(?<![a-z0-9]{q.capitalize()})(?<![a-z0-9]{q.upper()})" for q in _QUALIFIERS
)

KEY = r"(?!(?:OLD)?PWD\b)[A-Za-z0-9_.-]{0,128}?" + KEYWORD + r"[A-Za-z0-9_.-]{0,128}"

_KEY = re.compile(KEY + QUALIFIER_GUARD, re.ASCII)
_OTHER = re.compile(r"[^A-Za-z0-9_.-]", re.ASCII)


def is_secret_key(name: str) -> bool:
    return _KEY.fullmatch(_OTHER.sub("_", name)) is not None
