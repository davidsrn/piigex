from __future__ import annotations

import re

# Key names that mark a credential, shared by secrets_assignment (raw text) and the
# key-aware clean_json/scan_json path. Short keywords count only as whole word
# segments (split on _ - . and camelCase), so DB_PASS and redisPass match but
# passport does not; long ones may be glued on the left. secretary and max_tokens
# do not match. A key whose last segment is a qualifier such as
# count or type (token_count, auth_type) is not a credential.

_BEFORE = r"(?:(?<![A-Za-z0-9])|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z]))"
_AFTER = r"(?:(?![A-Za-z])|(?<=[a-z])(?=[A-Z]))"
# Long keywords may be glued to letters in front (PGPASSWORD, mytoken, clientsecret);
# short ones must start a segment so bypass, passport and spin stay plain.
_GLUED = r"(?i:pass(?:w(?:or)?ds?|phrases?)|secrets?(?:key)?|token|api[_.-]?keys?|credentials?)"
_SHORT = (
    r"(?:(?i:pwd|pass|access[_.-]?keys?|private[_.-]?keys?|authorization|auth|pin"
    r"|(?:encryption|signing|account)[_.-]?keys?(?![_.-]?(?:id|name|alias|version|arn|alg|path|file)))"
    # The n may be written plain, decomposed, or as the "_" is_secret_key puts there.
    r"|(?i:contrase)(?:[\u00f1\u00d1_]|[nN][\u0303_]?)(?i:as?))"
)
KEYWORD = r"(?:" + _GLUED + _AFTER + r"|" + _BEFORE + _SHORT + _AFTER + r")"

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
    "timeout",
    "interval",
    "port",
    "days",
    "ms",
    "budget",
    "policy",
    "method",
    "provider",
    "endpoint",
    "mode",
)
QUALIFIER_GUARD = "".join(
    rf"(?<![_.-](?i:{q}))(?<![a-z0-9]{q.capitalize()})(?<![a-z0-9]{q.upper()})" for q in _QUALIFIERS
)

KEY = r"(?!(?:OLD)?PWD\b)[A-Za-z0-9_.-]{0,128}?" + KEYWORD + r"[A-Za-z0-9_.-]{0,128}"

_KEY = re.compile(KEY + QUALIFIER_GUARD, re.ASCII)
_OTHER = re.compile(r"[^A-Za-z0-9_.-]", re.ASCII)


def is_secret_key(name: str) -> bool:
    return _KEY.fullmatch(_OTHER.sub("_", name)) is not None
