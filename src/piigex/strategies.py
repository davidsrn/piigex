from __future__ import annotations

from dataclasses import dataclass, field

__all__ = ["Hash", "Mask"]

_FIXED = 8


def _hidden(c: str) -> bool:
    # A byte kept with surrogateescape is part of the value, so it is masked too.
    return c.isalnum() or "\udc80" <= c <= "\udcff"


@dataclass(frozen=True)
class Mask:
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

    def _digest(self, value: str) -> str:
        # Loaded on first use, so `import piigex` does not pay for OpenSSL.
        import hashlib
        import hmac

        data = _canonical(value).encode("utf-8", errors="surrogatepass")
        return hmac.new(self.key, data, hashlib.sha256).hexdigest()[: self.length]


def _canonical(value: str) -> str:
    # Depends on the matched text only, never on the detector, so a value keeps
    # its digest when it changes label. Case and separators do not count.
    import unicodedata

    folded = unicodedata.normalize("NFKC", value).casefold()
    kept = "".join(c for c in folded if c.isalnum())
    return kept or folded
