"""How every command decodes its input and writes it back in the same encoding."""

from __future__ import annotations

import codecs
import re

BOM = "\ufeff"
# Wide input this short is too little to tell from text with a few NUL characters.
_WIDE_MIN = 8
ESCAPED = re.compile("[\udc80-\udcff]")
UTF8_MULTIBYTE = re.compile(
    rb"[\xc2-\xdf][\x80-\xbf]|\xe0[\xa0-\xbf][\x80-\xbf]|[\xe1-\xec\xee\xef][\x80-\xbf]{2}"
    rb"|\xed[\x80-\x9f][\x80-\xbf]|\xf0[\x90-\xbf][\x80-\xbf]{2}"
    rb"|[\xf1-\xf3][\x80-\xbf]{3}|\xf4[\x80-\x8f][\x80-\xbf]{2}"
)
# UTF-8 sequences that Windows-1252 text almost never produces: a 2-byte sequence
# led by C2/C3 (Windows-1252 "Â"/"Ã" before a symbol) or any 3- or 4-byte sequence.
# An uppercase accented letter before NBSP or a curly quote ("É\xa0", "É”") is a valid
# 2-byte UTF-8 sequence too, so it is not taken as evidence of UTF-8.
_UTF8_EVIDENT = re.compile(
    rb"[\xc2\xc3][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3}"
)
CP1252_NOTE = "input read as Windows-1252"
MIXED_UTF8 = "utf-8+surrogateescape"
_SOURCE_ENCODINGS = frozenset(
    {"cp1252", MIXED_UTF8, "utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"}
)
_CP1252_FALLBACK_NOTE = (
    "output has characters that do not exist in Windows-1252, so it was written as UTF-8"
)
NUL_ERROR = (
    "input contains NUL characters: it is probably UTF-16 or UTF-32 without a byte "
    "order mark, or binary. Convert it to UTF-8 first"
)
BOMS: tuple[tuple[bytes, str, int], ...] = (
    (codecs.BOM_UTF32_LE, "utf-32-le", 4),
    (codecs.BOM_UTF32_BE, "utf-32-be", 4),
    (codecs.BOM_UTF16_LE, "utf-16-le", 2),
    (codecs.BOM_UTF16_BE, "utf-16-be", 2),
)


class TranscriptFormatError(ValueError):
    # Defined here so that decoding does not load the transcript package;
    # piigex.transcript.segments exports this same class.
    pass


def bom_run(text: str) -> str:
    # A leading run of U+FEFF counts as one byte order mark (PowerShell 5 can write
    # two). It is kept in the output and skipped before scanning and parsing.
    return text[: len(text) - len(text.lstrip(BOM))]


def _utf8_bom_bytes(data: bytes) -> int:
    n = 0
    while data.startswith(codecs.BOM_UTF8, n):
        n += len(codecs.BOM_UTF8)
    return n


def decode_bytes(data: bytes) -> tuple[str, str]:
    # UTF-32 BOMs start with the UTF-16 ones, so they are checked first. UTF-8 is
    # decoded with surrogateescape: stray bytes survive the round trip unchanged
    # and the valid UTF-8 around them is still scanned.
    for bom, encoding, width in BOMS:
        if data.startswith(bom):
            if len(data) % width:
                raise TranscriptFormatError(
                    f"input starts with a {encoding.upper()} byte order mark but its "
                    f"length is not a multiple of {width} bytes"
                )
            try:
                return data.decode(encoding), encoding
            except UnicodeDecodeError as exc:
                raise TranscriptFormatError(
                    f"input is not valid {encoding.upper()} at byte {exc.start}"
                ) from exc
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        pass
    # Invalid UTF-8 is scored: more invalid high bytes than valid multi-byte UTF-8
    # sequences (UTF-8 BOMs do not count) means a Windows-1252 file, read as such
    # so accented names match. Anything else is mixed: stray bytes are kept with
    # surrogateescape and the audit checks them against a Windows-1252 reading.
    mixed = data.decode("utf-8", errors="surrogateescape")
    body = data[_utf8_bom_bytes(data) :]
    if len(ESCAPED.findall(mixed)) > len(UTF8_MULTIBYTE.findall(body)):
        try:
            return _decode_cp1252(data), "cp1252"
        except UnicodeDecodeError:
            pass
    return mixed, MIXED_UTF8


def _wide_nuls(data: bytes) -> bool:
    # UTF-16 or UTF-32 without a BOM: NUL bytes fill one position in every 2 or
    # every 4. More than half of them is enough, so characters outside Latin-1
    # do not hide the pattern.
    if len(data) < _WIDE_MIN:
        return False
    for width in (2, 4):
        for offset in range(width):
            slots = data[offset::width]
            if slots and slots.count(0) * 2 > len(slots):
                return True
    return False


def decode_input(data: bytes) -> tuple[str, str]:
    # decode_bytes for scrub and scan. NUL characters are kept, except in input
    # without a UTF-16 or UTF-32 BOM that has their NUL pattern, valid UTF-8 or
    # not. Leading UTF-8 BOMs are skipped first: they can sit in front of UTF-16.
    text, encoding = decode_bytes(data)
    if encoding in ("utf-8", "cp1252", MIXED_UTF8) and _wide_nuls(data[_utf8_bom_bytes(data) :]):
        raise TranscriptFormatError(NUL_ERROR)
    return text, encoding


def _decode_cp1252(data: bytes) -> str:
    n = _utf8_bom_bytes(data)
    return BOM * (n // len(codecs.BOM_UTF8)) + data[n:].decode("cp1252")


def encode_text(text: str, encoding: str) -> bytes:
    if encoding in ("utf-8", MIXED_UTF8):
        return text.encode("utf-8", errors="surrogateescape")
    run = bom_run(text) if encoding == "cp1252" else ""
    if run:
        return codecs.BOM_UTF8 * len(run) + text[len(run) :].encode("cp1252")
    return text.encode(encoding)


def decode_as(data: bytes, source: object) -> tuple[str, str, str | None]:
    # Decode a reply with the encoding the map recorded for the redacted input, so
    # restore writes the values back the way the original file had them. A reply
    # that is clearly in another encoding falls back to detection, with a note.
    if isinstance(source, str) and source in _SOURCE_ENCODINGS:
        bom = next((b for b, enc, _ in BOMS if data.startswith(b)), None)
        if source == MIXED_UTF8:
            if bom is None:
                return data.decode("utf-8", errors="surrogateescape"), source, None
        elif source == "cp1252":
            body = data[_utf8_bom_bytes(data) :]
            if bom is None and not (_strict_utf8(body) and _UTF8_EVIDENT.search(body)):
                try:
                    return _decode_cp1252(data), source, None
                except UnicodeDecodeError:
                    pass
        else:
            expected = next(b for b, enc, _ in BOMS if enc == source)
            if bom == expected:
                try:
                    return data.decode(source), source, None
                except UnicodeDecodeError:
                    pass
        text, encoding = decode_bytes(data)
        return (
            text,
            encoding,
            f"the input is not {source} like the redacted file; its encoding was detected",
        )
    text, encoding = decode_bytes(data)
    return text, encoding, None


def _strict_utf8(data: bytes) -> bool:
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def encode_output(text: str, encoding: str) -> tuple[bytes, str | None]:
    # Windows-1252 output falls back to UTF-8 when a character does not fit, which
    # can only come from a restored value: tokens are ASCII.
    if encoding == "cp1252":
        try:
            return encode_text(text, "cp1252"), None
        except UnicodeEncodeError:
            return encode_text(text, "utf-8"), _CP1252_FALLBACK_NOTE
    return encode_text(text, encoding), None
