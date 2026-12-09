from __future__ import annotations

import re

# Key names that mark a credential. Shared by secrets_assignment (raw text) and the
# key-aware clean_json/scan_json path. "pass" counts only as a whole key segment
# (DB_PASS, redisPass), never inside passport, bypass or PASSENGER.

KEYWORD = (
    r"(?:(?i:passw(?:or)?d|pwd|secret|token(?!s|i[sz]e)|api[_-]?key|access[_-]?key"
    r"|private[_-]?key|auth(?!or(?!i[sz]))|credential)"
    r"|(?<![A-Za-z0-9])(?i:pass)(?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9])[Pp]ass(?=[A-Z])"
    r"|(?<=[a-z0-9])Pass(?![a-z]))"
)

_KEYWORD = re.compile(KEYWORD, re.ASCII)
_ENV_DIRS = frozenset({"PWD", "OLDPWD"})


def is_secret_key(name: str) -> bool:
    return name not in _ENV_DIRS and _KEYWORD.search(name) is not None
