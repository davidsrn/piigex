from __future__ import annotations

import codecs
import json
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from os import PathLike
from pathlib import Path
from typing import Any, Literal, cast

from piigex.core import Scrubber
from piigex.detectors import get_detectors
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
_LATIN1_NOTE = "input is not valid UTF-8, read as Latin-1"
_MEMO_CHARS = 32_000_000


def decode_bytes(data: bytes) -> tuple[str, str]:
    if data.startswith(codecs.BOM_UTF16_LE):
        return data.decode("utf-16-le"), "utf-16-le"
    if data.startswith(codecs.BOM_UTF16_BE):
        return data.decode("utf-16-be"), "utf-16-be"
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return data.decode("latin-1"), "latin-1"


def dump_map(token_map: dict[str, Any]) -> str:
    return json.dumps(token_map, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


@dataclass(frozen=True)
class TranscriptResult:
    text: str
    token_map: dict[str, Any]
    report: dict[str, Any]
    data: Any = None
    encoding: str = "utf-8"

    def map_json(self) -> str:
        return dump_map(self.token_map)


class RestoredText(str):
    restored: int
    unknown: int

    def __new__(cls, text: str, restored: int = 0, unknown: int = 0) -> RestoredText:
        obj = super().__new__(cls, text)
        obj.restored = restored
        obj.unknown = unknown
        return obj


def _map_values(token_map: dict[str, Any]) -> dict[str, str]:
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


def restore(text: str, token_map: dict[str, Any]) -> RestoredText:
    values = _map_values(token_map)
    restored = 0
    unknown = 0

    def put_back(m: re.Match[str]) -> str:
        nonlocal restored, unknown
        value = values.get(m.group())
        if value is None:
            unknown += 1
            return m.group()
        restored += 1
        return value

    return RestoredText(TOKEN_RE.sub(put_back, text), restored, unknown)


class _ReservingTokenMap(TokenMap):
    def reserve(self, detector_name: str, upto: int) -> None:
        # Same effect as consuming 1..upto with placeholder keys, in O(1), so a
        # literal like {{PERSON_999999999}} in the input cannot stall the run.
        if upto > self._counters.get(detector_name, 0):
            self._counters[detector_name] = upto


class _MemoScrubber(Scrubber):
    # scan() is a pure function of the text. Transcripts repeat strings (cwd,
    # session ids, versions) and the audit re-scans unchanged values, so cache.
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._memo: dict[str, list[Match]] = {}
        self._memo_chars = 0

    def scan(self, text: str) -> list[Match]:
        hit = self._memo.get(text)
        if hit is not None:
            return hit
        out = super().scan(text)
        if self._memo_chars + len(text) <= _MEMO_CHARS:
            self._memo[text] = out
            self._memo_chars += len(text)
        return out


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
            if len(p.words) >= 2 or not lx.is_common_like(p.name)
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
                if w not in p.aliases and lx.is_common_like(w):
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
    ) -> None:
        if isinstance(names, str):
            names = (names,)
        self.names: tuple[str, ...] = tuple(n for n in (s.strip() for s in names) if n)
        self.self_identity = self_identity
        self.redact_remotes = redact_remotes
        self.detectors = list(detectors) if detectors is not None else None
        self.exclude = list(exclude) if exclude is not None else None
        self.regions = list(regions) if regions is not None else None
        self.prefer = list(prefer) if prefer is not None else None
        self.secrets = secrets

    # --- public ---------------------------------------------------------------------------

    def redact_file(
        self, path: str | PathLike[str], *, format: FormatOption = "auto"
    ) -> TranscriptResult:
        return self.redact_bytes(Path(path).read_bytes(), format=format, filename=str(path))

    def redact_bytes(
        self, data: bytes, *, format: FormatOption = "auto", filename: str | None = None
    ) -> TranscriptResult:
        text, encoding = decode_bytes(data)
        result = self.redact_text(text, format=format, filename=filename)
        if encoding == "latin-1":
            result.report["notes"].append(_LATIN1_NOTE)
        result.report["encoding"] = encoding
        return TranscriptResult(result.text, result.token_map, result.report, None, encoding)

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

    def _detectors(self) -> list[Detector]:
        if self.detectors is not None:
            names = list(self.detectors)
        else:
            names = [d.name for d in get_detectors(regions=self.regions)]
        if self.secrets:
            names += [n for n in SECRET_DETECTORS if n not in names]
        return get_detectors(names=names, exclude=self.exclude)

    def _run(
        self, text: str, fmt_opt: str, filename: str | None
    ) -> tuple[TranscriptResult, list[Segment], dict[int, str]]:
        if fmt_opt not in _FORMATS:
            raise ValueError(f"unknown format {fmt_opt!r}: use auto, text, json or jsonl")
        fmt: Format = (
            formats.detect_format(text, filename) if fmt_opt == "auto" else cast(Format, fmt_opt)
        )
        segments = formats.read_segments(text, fmt)
        dets = self._detectors()
        scrubber = _MemoScrubber(
            detectors=[d.name for d in dets], prefer=self.prefer, stable_tokens=True
        )
        keyed = next((d for d in dets if d.key_aware), None)
        reg = Registry.build(
            segments,
            names=self.names,
            self_identity=self.self_identity,
            redact_remotes=self.redact_remotes,
        )
        tm = _ReservingTokenMap()
        reserved = _reserve(text, dets, tm)
        values = ValueStore()
        new_texts: dict[int, str] = {}
        for seg in segments:
            out = _redact_segment(seg, reg, tm, scrubber, values, keyed)
            if out != seg.text:
                new_texts[seg.index] = out
        output = formats.write(text, fmt, segments, new_texts)
        audit = _audit(output, fmt, segments, reg, scrubber, keyed)
        report = _report(fmt, text, output, segments, new_texts, values, reserved, reg.notes, audit)
        token_map = values.to_map()
        return TranscriptResult(output, token_map, report), segments, new_texts


def _reserve(text: str, dets: Sequence[Detector], tm: _ReservingTokenMap) -> dict[str, int]:
    if "{{" not in text:
        return {}
    kinds: dict[str, str] = {d.token: d.name for d in dets}
    kinds.update({tok: name for name, tok in REGISTRY_KINDS.items()})
    reserved: dict[str, int] = {}
    for m in _TOKEN_PARTS.finditer(text):
        kind, num = m.group(1), int(m.group(2))
        if kind in kinds and num > reserved.get(kind, 0):
            reserved[kind] = num
    for kind, num in reserved.items():
        tm.reserve(kinds[kind], num)
    return dict(sorted(reserved.items()))


def _redact_segment(
    seg: Segment,
    reg: Registry,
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
        return reg.redact(seg.text, tm, scrubber, values, structural=True)
    return reg.redact(seg.text, tm, scrubber, values)


def _failure_kinds(text: str, reg: Registry, scrubber: Scrubber, into: Counter[str]) -> None:
    tokens = [m.span() for m in TOKEN_RE.finditer(text)]

    def free(s: int, e: int) -> bool:
        return not any(ts < e and s < te for ts, te in tokens)

    for m in scrubber.scan(text):
        if m.valid and free(m.start, m.end):
            into[m.name] += 1
    for h in reg._registry_hits(text, tokens):
        into[h.kind] += 1


def _blob(text: str) -> bool:
    # A UUID or timestamp is fully defined by its shape, so a checksum match
    # inside one is a coincidence (about 3 % of random UUIDs hit one). Only
    # base64 and data: blobs can hide real content.
    return not (formats._UUID.fullmatch(text) or formats._ISO_TS.fullmatch(text))


def _audit(
    output: str,
    fmt: Format,
    before: Sequence[Segment],
    reg: Registry,
    scrubber: Scrubber,
    keyed: Detector | None,
) -> _Audit:
    result = _Audit()
    after = formats.read_segments(output, fmt)
    if len(after) != len(before):
        result.failures["structure"] += 1
    watch = _Watch(reg)
    memo: dict[str, int] = {}
    for old, seg in zip(before, after, strict=False):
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
            if reg.audit(seg.text, structural=True):
                result.failures["structural"] += 1
            continue
        n = memo.get(seg.text)
        if n is None:
            n = reg.audit(seg.text, scrubber=scrubber)
            memo[seg.text] = n
        if n:
            _failure_kinds(seg.text, reg, scrubber, result.failures)
        watch.unspread_hits(seg.text, result.warnings)
    if fmt != "text":
        for key, count in Counter(formats.read_keys(output, fmt)).items():
            found: Counter[str] = Counter()
            watch.names(key, "key", found)
            for kind, n in found.items():
                result.warnings[kind] += n * count
    return result


def _unparsed_lines(text: str) -> int:
    n = 0
    body = text[1:] if text.startswith(formats.BOM) else text
    for line in body.split("\n"):
        line = line.rstrip("\r")
        if not line.strip():
            continue
        try:
            json.loads(line)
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
        "unparsed_lines": _unparsed_lines(text) if fmt == "jsonl" else 0,
        "reserved": reserved,
        "notes": list(dict.fromkeys(notes)),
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
    "decode_bytes",
    "dump_map",
    "restore",
]
