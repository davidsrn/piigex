from __future__ import annotations

import re
import unicodedata

from piigex.detectors import register
from piigex.detectors.base import Detector

# Latin letters (Latin-1, Latin Extended-A and B, Latin Extended Additional) and
# combining marks, so accented and NFD spellings match.
_LAT = r"A-Za-z\u00c0-\u00d6\u00d8-\u00f6\u00f8-\u024f\u1e00-\u1eff"
_MARK = r"\u0300-\u036f"
# Letters and marks of scripts that put spaces between words: Greek, Cyrillic, Armenian,
# Hebrew, Arabic, the Indic scripts and Georgian.
_SPACED = (
    r"\u0370-\u037d\u037f-\u0386\u0388-\u0559\u0560-\u0588\u0591-\u05bd\u05bf\u05c1-\u05f2"
    r"\u0610-\u061a\u0620-\u0669\u066e-\u06d3\u06d5-\u06ff\u0750-\u077f\u08a0-\u0963"
    r"\u0966-\u096f\u0971-\u0df3\u10a0-\u10fa\u10fc-\u10ff\u1c80-\u1cbf\u1f00-\u1fff"
)
# Scripts whose words, or an address and a particle, are written together: Thai, Lao,
# Burmese, Khmer, Korean, Japanese and Chinese. Prose in them may touch an address.
_JOINED = (
    r"\u0e01-\u0e3a\u0e40-\u0e4e\u0e81-\u0ecd\u1000-\u1049\u1050-\u109d\u1100-\u11ff"
    r"\u1780-\u17d3\u3005-\u3007\u3041-\u309f\u30a1-\u30fa\u30fc-\u30ff\u3400-\u4dbf"
    r"\u4e00-\u9fff\uac00-\ud7a3\uf900-\ufaff\uff66-\uff9d"
)
_LOCAL = rf"[0-9._%+\-{_LAT}{_MARK}{_SPACED}]"
# "'" and "&" count only between two word characters: sean.o'brien, r&d. A "'" after the
# prefix of a quoted literal does not: b'ana@example.com'.
_JOIN = (
    r"['\u2019&](?<![._%+\-]['\u2019&])(?![._%+\-])"
    r"(?!(?:(?<=(?<!\w)[BbFfNRrUu]')|(?<=(?<!\w)[BbFfRr]{2}'))[^'\s]{3,254}')"
)
# Labels of 1 to 63 characters with no "-" at either end. A Latin domain goes first, so it
# ends where prose in another script starts. The other form does not end inside the local
# part of an address that follows.
_PUNY = r"[Xx][Nn]--[A-Za-z0-9\-]{1,59}"
_DOMAIN = (
    rf"(?:(?:(?!-)[0-9\-{_LAT}{_MARK}]{{1,63}}(?<!-)\.)+(?:{_PUNY}|[A-Za-z]{{2,63}})"
    rf"|(?:(?!-)[0-9\-{_LAT}{_MARK}{_SPACED}{_JOINED}]{{1,63}}(?<!-)\.)+"
    rf"(?:{_PUNY}|[A-Za-z]{{2,63}}|[{_SPACED}{_JOINED}]{{2,63}})(?![A-Za-z0-9._%+\-]{{0,64}}(?:@|%40)))"
)


class EmailDetector(Detector):
    # Email addresses per RFC 5321 practical approximation, with "%40" for "@",
    # and with non-ASCII letters per RFC 6531 and RFC 5890.
    # https://tools.ietf.org/html/rfc5321
    name = "intl_email"
    token = "EMAIL"
    region = "intl"
    feasibility = "high"
    default_enabled = True

    pattern = re.compile(
        r"(?<![A-Za-z0-9._%+\-])"
        r"(?!git@(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org|ssh\.dev\.azure\.com)"
        r"[:/][A-Za-z0-9_~.-])"
        r"(?:"
        # In a query string or a path "&" is a separator: a=1&ana@example.com
        rf"(?<=[=/?&#:;]){_LOCAL}{{1,64}}(?:@|%40)"
        r"|(?!(?<=[=/?&#:;])[^\s@=/?&#:;]{1,64}&)"
        # The next lookahead only fails faster at the end of a plain word
        rf"{_LOCAL}{{1,64}}(?=['\u2019&@%])(?:{_JOIN}{_LOCAL}{{1,64}}){{0,3}}(?:@|%40)"
        # A name in the joined scripts, before a domain that starts in another script
        # than Latin, so 使用@app.route is no address
        rf"|[0-9._\-{_JOINED}]{{1,64}}@(?<=[{_JOINED}]@)"
        rf"(?=[A-Za-z0-9\-]{{0,62}}[{_SPACED}{_JOINED}])"
        r")"
        rf"{_DOMAIN}",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        if len(candidate) > 254:
            return False
        local, at, domain = candidate.partition("@")
        if not at:
            local, at, domain = candidate.partition("%40")
        return bool(at) and 1 <= len(local) <= 64 and "." in domain

    def normalize(self, candidate: str) -> str:
        value = unicodedata.normalize("NFC", candidate).lower()
        return value if "@" in value else value.replace("%40", "@", 1)


register(EmailDetector())
