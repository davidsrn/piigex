from __future__ import annotations

import re
from typing import Any

MAP_WARNING = "Contains the original values. Keep it local."
TOKEN_RE = re.compile(r"\{\{[A-Z][A-Z0-9_]*_\d+\}\}")
# Every token the default token_format can produce, counter or hash digest. Group 1
# is set when the token also has the TOKEN_RE shape, which is what .unknown counts.
_CANDIDATE = re.compile(r"\{\{(?:([A-Z][A-Z0-9_]*_\d+)|[A-Za-z0-9_]+)\}\}")


class RestoredText(str):
    restored: int
    unknown: int

    def __new__(cls, text: str, restored: int = 0, unknown: int = 0) -> RestoredText:
        obj = super().__new__(cls, text)
        obj.restored = restored
        obj.unknown = unknown
        return obj


def map_values(token_map: dict[str, Any]) -> dict[str, str]:
    if not isinstance(token_map, dict) or token_map.get("piigex_map") != 1:
        raise ValueError('not a piigex map: expected an object with "piigex_map": 1')
    tokens = token_map.get("tokens")
    if not isinstance(tokens, dict):
        raise ValueError('not a piigex map: "tokens" must be an object')
    out: dict[str, str] = {}
    for tok, entry in tokens.items():
        value = entry.get("value") if isinstance(entry, dict) else None
        if not isinstance(tok, str) or not isinstance(value, str):
            raise ValueError('not a piigex map: every token needs a string "value"')
        out[tok] = value
    return out


def _trie_regex(words: list[str]) -> str:
    # One regex for a set of literal strings that matches the longest one at
    # each position, in time bounded by the key length rather than the key count.
    root: dict[str, Any] = {}
    for w in words:
        node = root
        for ch in w:
            node = node.setdefault(ch, {})
        node[""] = {}
    return _node_regex(root)


def _node_regex(node: dict[str, Any]) -> str:
    parts: list[str] = []
    for ch in sorted(k for k in node if k):
        child = node[ch]
        run = [re.escape(ch)]
        while len(child) == 1 and "" not in child:
            ((nxt, child),) = child.items()
            run.append(re.escape(nxt))
        parts.append("".join(run) + _node_regex(child))
    if not parts:
        return ""
    body = parts[0] if len(parts) == 1 else "(?:" + "|".join(parts) + ")"
    # The end of a key is tried last, so a longer key wins.
    return f"(?:{body})?" if "" in node else body


def _pattern(values: dict[str, str]) -> re.Pattern[str]:
    # Keys of a custom token_format are matched literally in the same pass.
    literals = [k for k in values if k and not _CANDIDATE.fullmatch(k)]
    if not literals:
        return _CANDIDATE
    try:
        body = _trie_regex(literals)
        return re.compile(f"(?:{body})|{_CANDIDATE.pattern}")
    except RecursionError:
        literals.sort(key=lambda k: (-len(k), k))
        body = "|".join(map(re.escape, literals))
        return re.compile(f"{body}|{_CANDIDATE.pattern}")


def restore(text: str, token_map: dict[str, Any]) -> RestoredText:
    """Put the original values from ``token_map`` back into ``text``.

    Returns a ``str`` whose ``restored`` and ``unknown`` attributes count the tokens
    put back and the token-shaped strings that are not in the map.
    """
    values = map_values(token_map)
    restored = 0
    unknown = 0

    def put_back(m: re.Match[str]) -> str:
        nonlocal restored, unknown
        tok = m.group()
        value = values.get(tok)
        if value is None:
            if m.group(1) is not None:
                unknown += 1
            return tok
        restored += 1
        return value

    return RestoredText(_pattern(values).sub(put_back, text), restored, unknown)


__all__ = ["MAP_WARNING", "TOKEN_RE", "RestoredText", "map_values", "restore"]
