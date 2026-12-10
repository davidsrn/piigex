"""Replacement strategies for ``Scrubber(strategy=...)``: ``Mask`` and ``Hash``."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from piigex.detectors.base import Detector

__all__ = ["Hash", "Mask"]

_FIXED = 8
# Digest forms. "exact": secrets are case-sensitive, so the text is hashed as is.
# "text": emails and IP addresses, where a separator is part of the value.
# "compact": structured identifiers, whose separators and case are formatting.
_EXACT = "exact"
_TEXT = "text"
_COMPACT = "compact"
_TEXT_FORM_DETECTORS = frozenset({"intl_email", "intl_ipv4", "intl_ipv6"})


def _hidden(c: str) -> bool:
    # A byte kept with surrogateescape is part of the value, so it is masked too.
    return c.isalnum() or "\udc80" <= c <= "\udcff"


@dataclass(frozen=True)
class Mask:
    """Hide each letter and digit behind ``char``, keeping the last ``keep`` visible.

    Secrets and partial values become a fixed run of ``char`` instead.
    """

    keep: int = 4
    char: str = "*"

    def __post_init__(self) -> None:
        if isinstance(self.keep, bool) or not isinstance(self.keep, int) or self.keep < 0:
            raise ValueError("Mask keep must be an integer of 0 or more")
        if (
            not isinstance(self.char, str)
            or len(self.char) != 1
            or _hidden(self.char)
            or self.char in "{}"
        ):
            raise ValueError("Mask char must be one character that is not a letter, digit, { or }")

    def _apply(self, value: str) -> str:
        n = sum(1 for c in value if _hidden(c))
        hide = n - self.keep if n > self.keep else n
        out: list[str] = []
        for c in value:
            if hide and _hidden(c):
                out.append(self.char)
                hide -= 1
            else:
                out.append(c)
        return "".join(out)

    def _fixed(self) -> str:
        return self.char * _FIXED


@dataclass(frozen=True)
class Hash:
    """Replace a match with a keyed HMAC-SHA256 pseudonym of ``length`` hex digits.

    The same value and key always give the same token, so keep the key secret.
    """

    key: bytes = field(repr=False)
    length: int = 12

    def __post_init__(self) -> None:
        if not isinstance(self.key, bytes):
            raise TypeError("Hash key must be bytes")
        if len(self.key) < 16:
            raise ValueError("Hash key must be at least 16 bytes")
        if (
            isinstance(self.length, bool)
            or not isinstance(self.length, int)
            or not 12 <= self.length <= 64
        ):
            raise ValueError("Hash length must be an integer from 12 to 64")

    def _digest(self, value: str, form: str = _COMPACT) -> str:
        # Loaded on first use, so `import piigex` does not pay for OpenSSL.
        import hashlib
        import hmac

        data = _canonical(value, form).encode("utf-8", errors="surrogatepass")
        return hmac.new(self.key, data, hashlib.sha256).hexdigest()[: self.length]


def _digest_form(det: Detector) -> str:
    # The form follows the detector's class, not its own normalize(), so the
    # detectors that can share a value (docs/collisions.md) share a form and a
    # relabel keeps the digest.
    if det.region == "secrets" or det.value_group is not None or det.key_aware:
        return _EXACT
    if det.name in _TEXT_FORM_DETECTORS:
        return _TEXT
    return _COMPACT


def _canonical(value: str, form: str = _COMPACT) -> str:
    if form == _EXACT:
        return value
    import unicodedata

    folded = unicodedata.normalize("NFKC", value).casefold()
    if form == _TEXT:
        return folded
    kept = "".join(c for c in folded if c.isalnum())
    return kept or folded
