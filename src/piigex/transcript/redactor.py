from __future__ import annotations

import codecs
import json
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, replace
from os import PathLike
from pathlib import Path
from typing import Any, Literal, cast

from piigex._valuemap import RestoredText, restore
from piigex._version import PIIGEX_VERSION, stdnum_version
from piigex.core import Scrubber
from piigex.detectors import as_list, check_active, check_selection, get_detectors
from piigex.detectors.base import Detector
from piigex.presets import SECRET_DETECTORS, is_secret_key
from piigex.tokens import TokenMap
from piigex.transcript import formats
from piigex.transcript import lexicon as lx
from piigex.transcript.registry import REGISTRY_KINDS, TOKEN_RE, Registry, ValueStore
from piigex.transcript.segments import Format, Segment, TranscriptFormatError
from piigex.types import Match

FormatOption = Literal["auto", "text", "json", "jsonl"]

_FORMATS: frozenset[str] = frozenset({"auto", "text", "json", "jsonl"})
_TOKEN_PARTS = re.compile(r"\{\{([A-Z][A-Z0-9_]*)_(\d+)\}\}")
_MEMO_CHARS = 32_000_000
_ESCAPED = re.compile("[\udc80-\udcff]")
# Characters a valid multi-byte UTF-8 sequence decodes to (not a BOM, not a kept byte).
_UTF8_CHARS = re.compile("[^\x00-\x7f\udc80-\udcff\ufeff]")
_ESCAPED_BRACE = re.compile(r"\\u007[bB]")
_UTF8_MULTIBYTE = re.compile(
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
_CP1252_NOTE = "input read as Windows-1252"
MIXED_UTF8 = "utf-8+surrogateescape"
_SOURCE_ENCODINGS = frozenset(
    {"cp1252", MIXED_UTF8, "utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"}
)
_CP1252_FALLBACK_NOTE = (
    "output has characters that do not exist in Windows-1252, so it was written as UTF-8"
)
_NUL_ERROR = (
    "input contains NUL characters: it is probably UTF-16 or UTF-32 without a byte "
    "order mark, or binary. Convert it to UTF-8 first"
)
_BOMS: tuple[tuple[bytes, str, int], ...] = (
    (codecs.BOM_UTF32_LE, "utf-32-le", 4),
    (codecs.BOM_UTF32_BE, "utf-32-be", 4),
    (codecs.BOM_UTF16_LE, "utf-16-le", 2),
    (codecs.BOM_UTF16_BE, "utf-16-be", 2),
)


def decode_bytes(data: bytes) -> tuple[str, str]:
    # UTF-32 BOMs start with the UTF-16 ones, so they are checked first. UTF-8 is
    # decoded with surrogateescape: stray bytes survive the round trip unchanged
    # and the valid UTF-8 around them is still scanned.
    for bom, encoding, width in _BOMS:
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
    # sequences (a UTF-8 BOM does not count) means a Windows-1252 file, read as such
    # so accented names match. Anything else is mixed: stray bytes are kept with
    # surrogateescape and the audit checks them against a Windows-1252 reading.
    mixed = data.decode("utf-8", errors="surrogateescape")
    body = data[len(codecs.BOM_UTF8) :] if data.startswith(codecs.BOM_UTF8) else data
    if len(_ESCAPED.findall(mixed)) > len(_UTF8_MULTIBYTE.findall(body)):
        try:
            return _decode_cp1252(data), "cp1252"
        except UnicodeDecodeError:
            pass
    return mixed, MIXED_UTF8


def _decode_cp1252(data: bytes) -> str:
    if data.startswith(codecs.BOM_UTF8):
        return formats.BOM + data[len(codecs.BOM_UTF8) :].decode("cp1252")
    return data.decode("cp1252")


def encode_text(text: str, encoding: str) -> bytes:
    if encoding in ("utf-8", MIXED_UTF8):
        return text.encode("utf-8", errors="surrogateescape")
    if encoding == "cp1252" and text.startswith(formats.BOM):
        return codecs.BOM_UTF8 + text[len(formats.BOM) :].encode("cp1252")
    return text.encode(encoding)


def decode_as(data: bytes, source: object) -> tuple[str, str, str | None]:
    # Decode a reply with the encoding the map recorded for the redacted input, so
    # restore writes the values back the way the original file had them. A reply
    # that is clearly in another encoding falls back to detection, with a note.
    if isinstance(source, str) and source in _SOURCE_ENCODINGS:
        bom = next((b for b, enc, _ in _BOMS if data.startswith(b)), None)
        if source == MIXED_UTF8:
            if bom is None:
                return data.decode("utf-8", errors="surrogateescape"), source, None
        elif source == "cp1252":
            body = data[len(codecs.BOM_UTF8) :] if data.startswith(codecs.BOM_UTF8) else data
            if bom is None and not (_strict_utf8(body) and _UTF8_EVIDENT.search(body)):
                try:
                    return _decode_cp1252(data), source, None
                except UnicodeDecodeError:
                    pass
        else:
            expected = next(b for b, enc, _ in _BOMS if enc == source)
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


def _check_text(text: str) -> None:
    if "\x00" in text:
        raise TranscriptFormatError(_NUL_ERROR)


def dump_map(token_map: dict[str, Any]) -> str:
    return json.dumps(token_map, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


@dataclass(frozen=True)
class TranscriptResult:
    """The redacted text, the token map for ``restore`` and the audit report."""

    text: str
    token_map: dict[str, Any]
    report: dict[str, Any]
    data: Any = None
    encoding: str = "utf-8"

    def map_json(self) -> str:
        return dump_map(self.token_map)

    def to_bytes(self) -> bytes:
        return encode_output(self.text, self.encoding)[0]


class _ReservingTokenMap(TokenMap):
    def reserve(self, detector_name: str, upto: int) -> None:
        # Same effect as consuming 1..upto with placeholder keys, in O(1), so a
        # literal like {{PERSON_999999999}} in the input cannot stall the run.
        if upto > self._counters.get(detector_name, 0):
            self._counters[detector_name] = upto


_Scanned = tuple[list[Match], frozenset[tuple[int, int]]]


class _MemoScrubber(Scrubber):
    # scan() is a pure function of the text and the JSON key it sits under (hint,
    # set per segment). Transcripts repeat strings (cwd, session ids, versions)
    # and the audit re-scans unchanged values, so cache.
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._memo: dict[tuple[str, str | None], _Scanned] = {}
        self._memo_chars = 0
        self.hint: str | None = None

    def scan(self, text: str) -> list[Match]:
        return self._scan(text, self.hint)[0]

    def _clean_text(self, text: str, tm: TokenMap | None, hint: str | None = None) -> str:
        # clean() and clean_json() take their hint from the argument, not from
        # self.hint, so they must not run while a segment's hint is set.
        assert self.hint is None, "clean() would drop the segment's key hint"
        return super()._clean_text(text, tm, hint)

    def _scan(self, text: str, hint: str | None = None) -> _Scanned:
        key = (text, hint)
        hit = self._memo.get(key)
        if hit is not None:
            return hit
        out = super()._scan(text, hint)
        if self._memo_chars + len(text) <= _MEMO_CHARS:
            self._memo[key] = out
            self._memo_chars += len(text)
        return out


def _key_hint(seg: Segment) -> str | None:
    # The last string key on the segment's path, as clean_json passes it.
    return next((p for p in reversed(seg.key_path) if isinstance(p, str)), None)


def _secret_key(seg: Segment) -> bool:
    if seg.structural:
        return False
    for part in reversed(seg.key_path):
        if isinstance(part, str):
            return is_secret_key(part)
    return False


def _word_re(needles: Iterable[str], *, ignore_case: bool) -> re.Pattern[str] | None:
    parts = sorted({n for n in needles if n}, key=lambda n: (-len(n), n))
    if not parts:
        return None
    body = "|".join(parts)
    flags = re.IGNORECASE if ignore_case else 0
    return re.compile(r"(?<![^\W_])(?:" + body + r")(?![^\W_])", flags)


def _name_needle(name: str) -> str:
    return r"[ \t_.-]?".join(re.escape(w) for w in lx.fold(name).split())


def _count(pattern: re.Pattern[str] | None, text: str, *, fold: bool = True) -> int:
    if pattern is None or not text:
        return 0
    hay = lx.fold(text) if fold else text
    return sum(1 for _ in pattern.finditer(hay))


def _outside_tokens(pattern: re.Pattern[str] | None, text: str) -> int:
    if pattern is None or not text:
        return 0
    tokens = [m.span() for m in TOKEN_RE.finditer(text)]
    n = 0
    for m in pattern.finditer(text):
        if not any(s < m.end() and m.start() < e for s, e in tokens):
            n += 1
    return n


@dataclass
class _Audit:
    failures: Counter[str] = field(default_factory=Counter)
    warnings: Counter[str] = field(default_factory=Counter)


class _Watch:
    def __init__(self, reg: Registry) -> None:
        persons = [
            _name_needle(p.name)
            for p in reg.persons
            if len(p.words) >= 2 or not p.common_like(p.name)
        ]
        # A word from an existing cue or a seed that was folded into a pack-only person keeps
        # the needle it would have as a person of its own.
        persons += [
            _name_needle(w)
            for p in reg.persons
            for w, seed, existing in p.merged
            if (seed or existing) and not lx.is_common_like(w)
        ]
        # The name an existing cue gave before a suffix was cut keeps its needle too.
        persons += [
            _name_needle(" ".join(toks))
            for p in reg.persons
            for toks, words, _cap, _written in p.twins
            if len(words) >= 2 or not lx.is_common_like(words[0])
        ]
        accounts = [
            re.escape(lx.fold(v))
            for a in reg.accounts
            for v in (a.value, *a.variants)
            if len(a.value) >= 3
        ]
        self.persons = _word_re(persons, ignore_case=True)
        self.accounts = _word_re(accounts, ignore_case=True)
        unspread: list[str] = []
        for p in reg.persons:
            if p.seed or len(p.words) < 2:
                continue
            for w in {p.words[0], p.words[-1]}:
                if w not in p.aliases and p.common_like(w):
                    unspread.append(re.escape(w[:1].upper() + w[1:]))
        self.unspread = _word_re(unspread, ignore_case=False)
        quiet = [
            re.escape(a.value)
            for a in reg.accounts
            if a.person is None and not a.spread and len(a.value) >= 3
        ]
        self.quiet_accounts = _word_re(quiet, ignore_case=True)

    def names(self, text: str, where: str, into: Counter[str]) -> None:
        n = _count(self.persons, text)
        if n:
            into[f"person_in_{where}"] += n
        n = _count(self.accounts, text)
        if n:
            into[f"user_in_{where}"] += n

    def unspread_hits(self, text: str, into: Counter[str]) -> None:
        n = _outside_tokens(self.unspread, text)
        if n:
            into["unspread_alias"] += n
        n = _outside_tokens(self.quiet_accounts, text)
        if n:
            into["unspread_account"] += n


class TranscriptRedactor:
    """Redact names, accounts, hosts, identifiers and secrets in a chat transcript.

    Roles and structure stay as they are. Tokens are stable across one transcript.
    """

    def __init__(
        self,
        names: Sequence[str] = (),
        self_identity: bool = False,
        redact_remotes: bool = False,
        detectors: list[str] | None = None,
        exclude: list[str] | None = None,
        regions: list[str] | None = None,
        prefer: list[str] | None = None,
        secrets: bool = True,
        keep: Sequence[str] = (),
    ) -> None:
        # Each option is read once (it may be a generator) and checked before use.
        self.detectors = as_list(detectors, "detectors")
        self.exclude = as_list(exclude, "exclude")
        self.regions = as_list(regions, "regions")
        self.prefer = as_list(prefer, "prefer")
        self.secrets = secrets
        check_selection(
            detectors=self.detectors,
            regions=self.regions,
            exclude=self.exclude,
            prefer=self.prefer,
            covered=["secrets"],
            problems=self._conflicts(),
        )
        if isinstance(names, str):
            names = (names,)
        if isinstance(keep, str):
            keep = (keep,)
        self.names: tuple[str, ...] = tuple(n for n in (s.strip() for s in names) if n)
        self.keep: tuple[str, ...] = tuple(k for k in (s.strip() for s in keep) if k)
        self.self_identity = self_identity
        self.redact_remotes = redact_remotes
        self._check_active()

    # --- public ---------------------------------------------------------------------------

    def redact_file(
        self, path: str | PathLike[str], *, format: FormatOption = "auto"
    ) -> TranscriptResult:
        return self.redact_bytes(Path(path).read_bytes(), format=format, filename=str(path))

    def redact_bytes(
        self, data: bytes, *, format: FormatOption = "auto", filename: str | None = None
    ) -> TranscriptResult:
        text, encoding = decode_bytes(data)
        alt = None
        if encoding == "cp1252" and _UTF8_MULTIBYTE.search(data):
            # The file also holds valid UTF-8 sequences; the audit checks them read
            # as UTF-8, so a UTF-8 name in a mostly Windows-1252 file fails closed.
            alt = data.decode("utf-8", errors="surrogateescape")
        result, _, _ = self._run(text, format, filename, alt)
        if encoding == MIXED_UTF8:
            stray = len(_ESCAPED.findall(text))
            result.report["notes"].append(
                f"{stray} byte(s) are not valid UTF-8 and were kept unchanged; the audit "
                "checks them read as Windows-1252"
            )
        if encoding == "cp1252":
            result.report["notes"].append(_CP1252_NOTE)
        result.report["encoding"] = encoding
        token_map = result.token_map
        if encoding != "utf-8":
            # The redacted copy is often plain ASCII and carries no hint of its
            # encoding, so the map remembers it for restore.
            token_map = {**token_map, "source_encoding": encoding}
        return TranscriptResult(result.text, token_map, result.report, None, encoding)

    def redact_text(
        self, text: str, *, format: FormatOption = "auto", filename: str | None = None
    ) -> TranscriptResult:
        result, _, _ = self._run(text, format, filename)
        return result

    def redact_json(self, obj: Any) -> TranscriptResult:
        text = json.dumps(obj, ensure_ascii=False)
        result, segments, new_texts = self._run(text, "json", None)
        if len({s.key_path for s in segments}) != len(segments):
            raise ValueError("two keys collide once converted to JSON strings")
        repl = {segments[i].key_path: new for i, new in new_texts.items()}
        data = _rebuild(obj, (), repl)
        return TranscriptResult(result.text, result.token_map, result.report, data)

    # --- pipeline -------------------------------------------------------------------------

    def _utf8_hits(
        self, alt: str, output: str, fmt: Format, reg: Registry, scrubber: _MemoScrubber
    ) -> int:
        # Read the redacted Windows-1252 output back as UTF-8 and count what the
        # registries, watchers and detectors find there that touches a character
        # from a valid multi-byte UTF-8 sequence.
        try:
            out_alt = encode_text(output, "cp1252").decode("utf-8", errors="surrogateescape")
            alt_segments = formats.read_segments(alt, fmt)
            out_segments = formats.read_segments(out_alt, fmt)
            keys = formats.read_keys(out_alt, fmt) if fmt != "text" else []
        except (UnicodeError, TranscriptFormatError, ValueError):
            return 1
        alt_reg = Registry.build(
            alt_segments, names=self.names, keep=self.keep, redact_remotes=self.redact_remotes
        )
        check = _StrayCheck([reg, alt_reg], scrubber)
        hits = 0
        for seg in out_segments:
            scrubber.hint = _key_hint(seg)
            hits += check.count_utf8(seg.text)
        scrubber.hint = None
        return hits + sum(check.count_utf8(k) for k in keys)

    def _conflicts(self) -> tuple[list[str], list[str]]:
        # The secrets region counts as selected when the secrets detectors are on;
        # naming it with secrets=False is a contradiction, not a request to add them.
        problems: tuple[list[str], list[str]] = ([], [])
        named = [r for r in self.regions or () if r.lower() == "secrets"]
        if self.detectors is None and named and not self.secrets:
            problems[0].append(f"regions entry {named[0]!r} conflicts with secrets=False")
            problems[1].append("--regions secrets conflicts with --no-secrets")
        return problems

    def _check_active(self) -> None:
        check_active(self._detectors(), detectors=self.detectors, regions=self.regions)

    def _detectors(self) -> list[Detector]:
        if self.detectors is not None:
            names = list(self.detectors)
        else:
            names = [d.name for d in get_detectors(regions=self.regions)]
        if self.secrets:
            names += [n for n in SECRET_DETECTORS if n not in names]
        return get_detectors(names=names, exclude=self.exclude)

    def _run(
        self, text: str, fmt_opt: str, filename: str | None, alt: str | None = None
    ) -> tuple[TranscriptResult, list[Segment], dict[int, str]]:
        if fmt_opt not in _FORMATS:
            raise ValueError(f"unknown format {fmt_opt!r}: use auto, text, json or jsonl")
        _check_text(text)
        fmt: Format = (
            formats.detect_format(text, filename) if fmt_opt == "auto" else cast(Format, fmt_opt)
        )
        segments = formats.read_segments(text, fmt)
        dets = self._detectors()
        scrubber = _MemoScrubber(
            detectors=[d.name for d in dets], prefer=self.prefer, stable_tokens=True
        )
        keyed = next((d for d in dets if d.key_aware), None)
        bare = Registry()
        reg = Registry.build(
            segments,
            names=self.names,
            keep=self.keep,
            self_identity=self.self_identity,
            redact_remotes=self.redact_remotes,
        )
        shadow_reg = None
        if any(_ESCAPED.search(s.text) for s in segments):
            shadow_reg = Registry.build(
                [replace(s, text=_shadow(s.text)) for s in segments],
                names=self.names,
                keep=self.keep,
                redact_remotes=self.redact_remotes,
            )
        tm = _ReservingTokenMap()
        reserved = _reserve(_token_sources(text, fmt, segments), dets, tm)
        values = ValueStore()
        new_texts: dict[int, str] = {}
        for seg in segments:
            scrubber.hint = _key_hint(seg)
            out = _redact_segment(seg, reg, bare, tm, scrubber, values, keyed)
            if out != seg.text:
                new_texts[seg.index] = out
        scrubber.hint = None
        output = formats.write(text, fmt, segments, new_texts)
        stray = _StrayCheck([reg] if shadow_reg is None else [reg, shadow_reg], scrubber)
        audit = _audit(output, fmt, segments, reg, scrubber, keyed, stray)
        if alt is not None:
            audit.failures["stray_bytes"] += self._utf8_hits(alt, output, fmt, reg, scrubber)
        report = _report(
            fmt, text, output, segments, new_texts, values, reserved, reg.notes, audit, reg.kept
        )
        token_map = values.to_map()
        return TranscriptResult(output, token_map, report), segments, new_texts


def _token_sources(text: str, fmt: Format, segments: Sequence[Segment]) -> list[str]:
    # Raw text plus decoded values and keys, so a token written with JSON escapes
    # (\u007b\u007bPERSON_1\u007d\u007d) is reserved too.
    sources = [text]
    sources.extend(s.text for s in segments if "{{" in s.text)
    if fmt != "text" and _ESCAPED_BRACE.search(text):
        sources.extend(k for k in formats.read_keys(text, fmt) if "{{" in k)
    return sources


def _reserve(
    sources: Iterable[str], dets: Sequence[Detector], tm: _ReservingTokenMap
) -> dict[str, int]:
    kinds: dict[str, str] = {d.token: d.name for d in dets}
    kinds.update({tok: name for name, tok in REGISTRY_KINDS.items()})
    reserved: dict[str, int] = {}
    for source in sources:
        if "{{" not in source:
            continue
        for m in _TOKEN_PARTS.finditer(source):
            kind, num = m.group(1), int(m.group(2))
            if kind in kinds and num > reserved.get(kind, 0):
                reserved[kind] = num
    for kind, num in reserved.items():
        tm.reserve(kinds[kind], num)
    return dict(sorted(reserved.items()))


def _redact_segment(
    seg: Segment,
    reg: Registry,
    bare: Registry,
    tm: TokenMap,
    scrubber: Scrubber,
    values: ValueStore,
    keyed: Detector | None,
) -> str:
    if keyed is not None and _secret_key(seg) and keyed.validate_keyed(seg.text):
        tok = "{{" + f"{keyed.token}_{tm.get(keyed.name, keyed.normalize(seg.text))}" + "}}"
        values.record(tok, keyed.name, seg.text)
        return tok
    if seg.opaque:
        return seg.text
    if seg.structural:
        # Detectors still run on schema-like values; only the exact whole-value
        # match replaces person aliases, so "type": "user" never becomes a PERSON.
        out = bare.redact(seg.text, tm, scrubber, values)
        if out != seg.text:
            return out
        return reg.redact(seg.text, tm, scrubber, values, structural=True)
    return reg.redact(seg.text, tm, scrubber, values)


def _scrubber_hits(text: str, scrubber: Scrubber, into: Counter[str], prefix: str = "") -> int:
    tokens = [m.span() for m in TOKEN_RE.finditer(text)]
    n = 0
    for m in scrubber.scan(text):
        if m.valid and not any(ts < m.end and m.start < te for ts, te in tokens):
            into[prefix + m.name] += 1
            n += 1
    return n


def _failure_kinds(text: str, reg: Registry, scrubber: Scrubber, into: Counter[str]) -> None:
    _scrubber_hits(text, scrubber, into)
    tokens = [m.span() for m in TOKEN_RE.finditer(text)]
    for h in reg.registry_hits(text, tokens):
        into[h.kind] += 1


def _blob(text: str) -> bool:
    # A UUID or timestamp is fully defined by its shape, so a checksum match
    # inside one is a coincidence (about 3 % of random UUIDs hit one). Only
    # base64 and data: blobs can hide real content.
    return not formats.is_opaque_id(text)


def _audit(
    output: str,
    fmt: Format,
    before: Sequence[Segment],
    reg: Registry,
    scrubber: _MemoScrubber,
    keyed: Detector | None,
    stray: _StrayCheck,
) -> _Audit:
    result = _Audit()
    after = formats.read_segments(output, fmt)
    if len(after) != len(before):
        result.failures["structure"] += 1
    watch = _Watch(reg)
    memo: dict[tuple[str, str | None], int] = {}
    for old, seg in zip(before, after, strict=False):
        scrubber.hint = _key_hint(seg)
        escaped = stray.count(seg.text)
        if escaped:
            result.failures["stray_bytes"] += escaped
        if old.opaque and seg.text == old.text and _blob(old.text):
            watch.names(old.text, "opaque", result.warnings)
            for m in scrubber.scan(old.text):
                if m.valid:
                    result.warnings["match_in_opaque"] += 1
        if keyed is not None and _secret_key(seg) and keyed.validate_keyed(seg.text):
            if not TOKEN_RE.fullmatch(seg.text):
                result.failures[keyed.name] += 1
            continue
        if seg.opaque:
            continue
        if seg.structural:
            if not _scrubber_hits(seg.text, scrubber, result.failures) and reg.audit(
                seg.text, structural=True
            ):
                result.failures["structural"] += 1
            continue
        n = memo.get((seg.text, scrubber.hint))
        if n is None:
            n = reg.audit(seg.text, scrubber=scrubber)
            memo[(seg.text, scrubber.hint)] = n
        if n:
            _failure_kinds(seg.text, reg, scrubber, result.failures)
        watch.unspread_hits(seg.text, result.warnings)
    scrubber.hint = None
    if fmt != "text":
        for key, count in Counter(formats.read_keys(output, fmt)).items():
            escaped = stray.count(key)
            if escaped:
                result.failures["stray_bytes"] += escaped * count
            found: Counter[str] = Counter()
            watch.names(key, "key", found)
            _scrubber_hits(key, scrubber, found, "match_in_key:")
            for kind, n in found.items():
                result.warnings[kind] += n * count
    return result


def _shadow(text: str) -> str:
    # Each escaped byte becomes one Windows-1252 character (U+FFFD when undefined),
    # so positions in the shadow match positions in the text.
    def as_cp1252(m: re.Match[str]) -> str:
        raw = bytes(ord(c) - 0xDC00 for c in m.group())
        return raw.decode("cp1252", errors="replace")

    return _ESCAPED.sub(as_cp1252, text)


def _fold_map(text: str) -> tuple[str, list[int]]:
    parts: list[str] = []
    index: list[int] = []
    for i, c in enumerate(text):
        f = lx.fold(c)
        parts.append(f)
        index.extend([i] * len(f))
    return "".join(parts), index


class _StrayCheck:
    # Fail closed on bytes kept with surrogateescape: anything the registry, the
    # name watchers or the detectors find in a Windows-1252 reading that touches
    # such a byte was not redacted.
    def __init__(self, regs: Sequence[Registry], scrubber: Scrubber) -> None:
        self.regs = list(regs)
        self.watches = [_Watch(r) for r in self.regs]
        self.scrubber = scrubber

    def count(self, text: str) -> int:
        if not text or _ESCAPED.search(text) is None:
            return 0
        marks = [m.span() for m in _ESCAPED.finditer(text)]
        return self._groups(text, _shadow(text), marks)

    def count_utf8(self, text: str) -> int:
        # The same check on a UTF-8 reading, where the marked characters are the
        # ones decoded from valid multi-byte sequences.
        marks = [m.span() for m in _UTF8_CHARS.finditer(text)]
        return self._groups(text, text, marks) if marks else 0

    def _groups(self, text: str, shadow: str, marks: list[tuple[int, int]]) -> int:
        tokens = [m.span() for m in TOKEN_RE.finditer(shadow)]
        spans: list[tuple[int, int]] = []
        for reg in self.regs:
            spans.extend((h.start, h.end) for h in reg.registry_hits(shadow, tokens))
        for m in self.scrubber.scan(shadow):
            if m.valid and not any(ts < m.end and m.start < te for ts, te in tokens):
                spans.append((m.start, m.end))
        folded, index = _fold_map(shadow)
        for watch in self.watches:
            for pattern in (watch.persons, watch.accounts):
                if pattern is None:
                    continue
                for wm in pattern.finditer(folded):
                    if wm.end() > wm.start():
                        spans.append((index[wm.start()], index[wm.end() - 1] + 1))
        spans.extend(_cut_values(text, shadow, marks, tokens))
        hits = sorted(sp for sp in spans if any(ms < sp[1] and sp[0] < me for ms, me in marks))
        groups = 0
        last_end = -1
        for start, end in hits:
            if start >= last_end:
                groups += 1
            last_end = max(last_end, end)
        return groups


_GLUE = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._%+-")


def _cut_values(
    text: str, shadow: str, marks: Sequence[tuple[int, int]], tokens: Sequence[tuple[int, int]]
) -> list[tuple[int, int]]:
    # A stray letter glued to a token means a value was cut at that byte: an
    # email "marta.n\xfa\xf1ez@example.com" leaves "marta.n" plus the bytes before
    # {{EMAIL_1}}. Walk out from each run over word-like characters and other stray
    # bytes; touching a token is a hit.
    starts = {s for s, _ in tokens}
    ends = {e for _, e in tokens}
    out: list[tuple[int, int]] = []
    for ms, me in marks:
        if not any(c.isalnum() for c in shadow[ms:me]):
            continue
        left, right = ms, me
        while left > 0 and (text[left - 1] in _GLUE or _ESCAPED.match(text[left - 1])):
            left -= 1
        while right < len(text) and (text[right] in _GLUE or _ESCAPED.match(text[right])):
            right += 1
        if left in ends or right in starts:
            out.append((left, right))
    return out


def _unparsed_lines(text: str) -> int:
    n = 0
    body = text[1:] if text.startswith(formats.BOM) else text
    for line in body.split("\n"):
        line = line.rstrip("\r")
        if not line.strip():
            continue
        try:
            formats.loads(line)
        except (ValueError, RecursionError):
            n += 1
    return n


def _kind_of(token: str) -> str:
    m = _TOKEN_PARTS.fullmatch(token)
    return m.group(1) if m else token


def _report(
    fmt: Format,
    text: str,
    output: str,
    segments: Sequence[Segment],
    new_texts: dict[int, str],
    values: ValueStore,
    reserved: dict[str, int],
    notes: Sequence[str],
    audit: _Audit,
    kept: int = 0,
) -> dict[str, Any]:
    tokens = Counter(_kind_of(tok) for tok, _ in values.items())
    replacements = Counter(
        _kind_of(m.group()) for m in TOKEN_RE.finditer(output) if m.group() in values
    )
    return {
        "format": fmt,
        "segments": len(segments),
        "changed_segments": len(new_texts),
        "tokens": dict(sorted(tokens.items())),
        "replacements": dict(sorted(replacements.items())),
        "audit": {
            "failures": sum(audit.failures.values()),
            "failure_kinds": dict(sorted(audit.failures.items())),
            "warnings": sum(audit.warnings.values()),
            "warning_kinds": dict(sorted(audit.warnings.items())),
        },
        "kept": kept,
        "unparsed_lines": _unparsed_lines(text) if fmt == "jsonl" else 0,
        "reserved": reserved,
        "notes": list(dict.fromkeys(notes)),
        "piigex_version": PIIGEX_VERSION,
        "stdnum_version": stdnum_version(),
    }


def _json_key(key: object) -> str:
    if isinstance(key, str):
        return key
    return str(next(iter(json.loads(json.dumps({key: 0})))))


def _rebuild(node: Any, path: tuple[str | int, ...], repl: dict[tuple[str | int, ...], str]) -> Any:
    if path in repl:
        return repl[path]
    if isinstance(node, dict):
        return {k: _rebuild(v, (*path, _json_key(k)), repl) for k, v in node.items()}
    if isinstance(node, list):
        return [_rebuild(v, (*path, i), repl) for i, v in enumerate(node)]
    if isinstance(node, tuple):
        return tuple(_rebuild(v, (*path, i), repl) for i, v in enumerate(node))
    return node


__all__ = [
    "FormatOption",
    "RestoredText",
    "TranscriptFormatError",
    "TranscriptRedactor",
    "TranscriptResult",
    "MIXED_UTF8",
    "decode_as",
    "decode_bytes",
    "dump_map",
    "encode_output",
    "encode_text",
    "restore",
]
