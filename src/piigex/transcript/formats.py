from __future__ import annotations

import json
import json.decoder
import re
from collections.abc import Callable, Iterator
from typing import Any, NamedTuple

from piigex.transcript.segments import Format, Segment, TranscriptFormatError, Zone

BOM = "\ufeff"

_UUID = re.compile(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")
_ISO_TS = re.compile(
    r"\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?:[Zz]|[+-]\d{2}(?::?\d{2})?)?",
    re.ASCII,
)
_BASE64 = re.compile(r"[A-Za-z0-9+/=_-]+")
_DATA_URI = re.compile(
    r"data:(?:[A-Za-z][\w.+-]*/[A-Za-z0-9][\w.+-]*)?(?:;(?i:charset)=[\w.:-]+)*"
    r";base64,[A-Za-z0-9+/=_-]{64,}",
    re.ASCII,
)
_BASE64_MIN = 200
_DIGIT = re.compile(r"[0-9]")
_LOWER = re.compile(r"[a-z]")
_UPPER = re.compile(r"[A-Z]")
_ENUM = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{0,40}")
_BIG_INT = re.compile(r"-?[0-9]{6,}")
_scanstring: Callable[[str, int], tuple[str, int]] = json.decoder.scanstring  # type: ignore[attr-defined]

_WS = re.compile(r"[ \t\n\r]+")
_SCALAR = re.compile(r"[^\s,\]}:\"{\[]+")
_FENCE_OPEN = re.compile(r" {0,3}(`{3,}|~{3,})")
_FENCE_CLOSE = re.compile(r" {0,3}(`{3,}|~{3,})[ \t]*")

_STRUCTURAL_KEYS = frozenset({"type", "role"})
_MACHINE_BLOCKS = frozenset(
    {"tool_use", "tool_result", "thinking", "redacted_thinking", "image", "document"}
)
_INJECTED_TAGS = (
    "<system-reminder>",
    "<command-",
    "<local-command",
    "<user-prompt-submit-hook>",
    "<bash-input>",
    "<bash-stdout>",
    "<bash-stderr>",
    "<task-notification>",
)
_CODEX_INJECTED_TAGS = ("<environment_context>", "<user_instructions>", "<permissions")
_ALL_INJECTED_TAGS = _INJECTED_TAGS + _CODEX_INJECTED_TAGS
_PROFILE_CONTENT_KEYS = ("user_profile", "user_instructions")
_PROFILE_KEYS = frozenset({"about_user_message", "about_model_message"})
_CC_TYPES = frozenset({"user", "assistant"})
_CHAT_ROLES = frozenset({"user", "assistant"})
_GENERIC_ROLES = frozenset({"user", "human", "assistant"})
_CODEX_TEXT_TYPES = frozenset({"input_text", "output_text"})
_TEXT_TYPES = frozenset({"text"})
_GENERIC_TEXT_TYPES = _TEXT_TYPES | _CODEX_TEXT_TYPES

Marks = set[tuple[int, int]]


def _one_of(value: Any, options: frozenset[str]) -> bool:
    return isinstance(value, str) and value in options


class _Obj:
    __slots__ = ("pairs", "index")

    def __init__(self, pairs: list[tuple[str, Any]]) -> None:
        self.pairs = pairs
        self.index = {k: i for i, (k, _) in enumerate(pairs)}

    def get(self, key: str) -> Any:
        i = self.index.get(key)
        return None if i is None else self.pairs[i][1]


class _Num(str):
    __slots__ = ()


class _Lit(NamedTuple):
    start: int
    end: int
    is_key: bool
    path: tuple[str | int, ...]
    value: str
    number: bool


class _Value(NamedTuple):
    path: tuple[str | int, ...]
    text: str
    conversation: bool
    structural: bool
    number: bool


def _strip_bom(text: str) -> tuple[str, str]:
    # A leading run of U+FEFF is one byte order mark: write() puts the whole run back.
    body = text.lstrip(BOM)
    return text[: len(text) - len(body)], body


def loads(text: str) -> Any:
    return json.loads(text, object_pairs_hook=_Obj, parse_int=_Num)


def _parse(text: str) -> Any:
    try:
        return loads(text)
    except json.JSONDecodeError as exc:
        raise TranscriptFormatError(
            f"invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc
    except RecursionError as exc:
        raise TranscriptFormatError("invalid JSON: nesting too deep") from exc


def _try_parse(text: str) -> tuple[bool, Any]:
    try:
        return True, loads(text)
    except (json.JSONDecodeError, RecursionError):
        return False, None


def _is_base64_blob(value: str) -> bool:
    return (
        len(value) >= _BASE64_MIN
        and _BASE64.fullmatch(value) is not None
        and _DIGIT.search(value) is not None
        and _LOWER.search(value) is not None
        and _UPPER.search(value) is not None
        and value.count("/") <= len(value) // 16 + 2
    )


def is_opaque_id(value: str) -> bool:
    return _UUID.fullmatch(value) is not None or _ISO_TS.fullmatch(value) is not None


def is_opaque(value: str) -> bool:
    if is_opaque_id(value):
        return True
    if _is_base64_blob(value):
        return True
    return value.startswith("data:") and _DATA_URI.fullmatch(value) is not None


def _lines(text: str) -> Iterator[tuple[int, int, int, int]]:
    pos = 0
    line_no = 0
    n = len(text)
    while pos < n:
        line_no += 1
        nl = text.find("\n", pos)
        stop = n if nl < 0 else nl + 1
        end = nl if nl >= 0 else n
        if end > pos and text[end - 1] == "\r":
            end -= 1
        yield line_no, pos, end, stop
        pos = stop


def detect_format(text: str, filename: str | None = None) -> Format:
    _, body = _strip_bom(text)
    jsonl_ext = filename is not None and filename.lower().endswith(".jsonl")
    ok, root = _try_parse(body)
    if ok and not isinstance(root, (_Obj, list)):
        return "text"
    if ok:
        if jsonl_ext and isinstance(root, _Obj) and "\n" not in body.strip():
            return "jsonl"
        return "json"
    if jsonl_ext:
        return "jsonl"
    nonblank = 0
    objects = 0
    for _, start, end, _ in _lines(body):
        line = body[start:end].strip()
        if not line:
            continue
        nonblank += 1
        if line.startswith("{") and isinstance(_try_parse(line)[1], _Obj):
            objects += 1
    return "jsonl" if objects >= 2 and objects * 2 > nonblank else "text"


def _has_u_escape(raw: str) -> bool:
    b = raw.find("\\")
    while b >= 0:
        if raw[b + 1 : b + 2] == "u":
            return True
        b = raw.find("\\", b + 2)
    return False


def _tokenize(text: str, base: tuple[str | int, ...] = ()) -> Iterator[_Lit]:
    kinds: list[bool] = []
    expect_key: list[bool] = []
    path: list[str | int] = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == '"':
            try:
                value, end = _scanstring(text, i + 1)
            except json.JSONDecodeError as exc:
                raise TranscriptFormatError(
                    f"unterminated or invalid string at offset {i}"
                ) from exc
            if kinds and kinds[-1] and expect_key[-1]:
                expect_key[-1] = False
                path[-1] = value
                yield _Lit(i, end, True, base + tuple(path), value, False)
            else:
                yield _Lit(i, end, False, base + tuple(path), value, False)
            i = end
        elif c in " \t\n\r":
            m = _WS.match(text, i)
            i = m.end() if m else i + 1
        elif c == "{":
            kinds.append(True)
            expect_key.append(True)
            path.append("")
            i += 1
        elif c == "[":
            kinds.append(False)
            expect_key.append(False)
            path.append(0)
            i += 1
        elif c in "}]":
            if not kinds:
                raise TranscriptFormatError(f"unbalanced {c!r} at offset {i}")
            kinds.pop()
            expect_key.pop()
            path.pop()
            i += 1
        elif c == ",":
            if kinds:
                if kinds[-1]:
                    expect_key[-1] = True
                else:
                    idx = path[-1]
                    assert isinstance(idx, int)
                    path[-1] = idx + 1
            i += 1
        elif c == ":":
            i += 1
        else:
            m = _SCALAR.match(text, i)
            if m is None:
                raise TranscriptFormatError(f"unexpected {c!r} at offset {i}")
            raw = m.group()
            if _BIG_INT.fullmatch(raw):
                yield _Lit(i, m.end(), False, base + tuple(path), raw, True)
            i = m.end()


def _injected(text: str, tags: tuple[str, ...]) -> bool:
    return text.lstrip().startswith(tags)


def _mark(container: _Obj, key: str, tags: tuple[str, ...] | None, marks: Marks) -> None:
    value = container.get(key)
    if isinstance(value, str) and not (tags and _injected(value, tags)):
        marks.add((id(container), container.index[key]))


def _mark_text_children(
    content: Any, types: frozenset[str], tags: tuple[str, ...] | None, marks: Marks
) -> None:
    if not isinstance(content, list):
        return
    for child in content:
        if isinstance(child, _Obj) and _one_of(child.get("type"), types):
            _mark(child, "text", tags, marks)


def _rules_claude_code(obj: _Obj, marks: Marks) -> bool:
    kind = obj.get("type")
    message = obj.get("message")
    if not _one_of(kind, _CC_TYPES) or not isinstance(message, _Obj):
        return False
    if obj.get("isMeta") is True or obj.get("isSidechain") is True:
        return True
    tags = _INJECTED_TAGS if kind == "user" else None
    if isinstance(message.get("content"), str):
        _mark(message, "content", tags, marks)
    else:
        _mark_text_children(message.get("content"), _TEXT_TYPES, tags, marks)
    return True


def _rules_codex(obj: _Obj, marks: Marks) -> bool:
    if obj.get("type") != "response_item":
        return False
    payload = obj.get("payload")
    if isinstance(payload, _Obj) and _one_of(payload.get("role"), _CHAT_ROLES):
        tags = _CODEX_INJECTED_TAGS if payload.get("role") == "user" else None
        _mark_text_children(payload.get("content"), _CODEX_TEXT_TYPES, tags, marks)
    return True


def _rules_chatgpt(obj: _Obj, marks: Marks) -> None:
    mapping = obj.get("mapping")
    if not isinstance(mapping, _Obj):
        return
    for _, node in mapping.pairs:
        msg = node.get("message") if isinstance(node, _Obj) else None
        if not isinstance(msg, _Obj):
            continue
        content = msg.get("content")
        if not isinstance(content, _Obj):
            continue
        if content.get("content_type") == "user_editable_context":
            for key in _PROFILE_CONTENT_KEYS:
                _mark(content, key, None, marks)
        author = msg.get("author")
        role = author.get("role") if isinstance(author, _Obj) else None
        parts = content.get("parts")
        if _one_of(role, _CHAT_ROLES) and isinstance(parts, list):
            for j, part in enumerate(parts):
                if isinstance(part, str):
                    marks.add((id(parts), j))


def _rules_claude_ai(obj: _Obj, marks: Marks) -> None:
    chat = obj.get("chat_messages")
    if not isinstance(chat, list):
        return
    for item in chat:
        if isinstance(item, _Obj):
            _mark(item, "text", None, marks)
            _mark_text_children(item.get("content"), _TEXT_TYPES, None, marks)


def _rules_generic(obj: _Obj, marks: Marks) -> None:
    role = obj.get("role")
    if _one_of(role, _GENERIC_ROLES):
        tags = None if role == "assistant" else _ALL_INJECTED_TAGS
        content = obj.get("content")
        if not isinstance(content, list):
            _mark(obj, "content", tags, marks)
            return
        for j, child in enumerate(content):
            if isinstance(child, str):
                if not (tags and _injected(child, tags)):
                    marks.add((id(content), j))
            elif isinstance(child, _Obj) and _one_of(child.get("type"), _GENERIC_TEXT_TYPES):
                _mark(child, "text", tags, marks)


def _apply_rules(obj: _Obj, marks: Marks) -> bool:
    claimed = _rules_claude_code(obj, marks)
    claimed = _rules_codex(obj, marks) or claimed
    _rules_chatgpt(obj, marks)
    _rules_claude_ai(obj, marks)
    if not claimed:
        _rules_generic(obj, marks)
    return claimed


def _children(node: Any) -> Iterator[tuple[int, str | int, Any]]:
    if isinstance(node, _Obj):
        return ((i, k, v) for i, (k, v) in enumerate(node.pairs))
    return ((i, i, v) for i, v in enumerate(node))


def _enter(node: Any, locked: bool, marks: Marks) -> bool:
    if locked or not isinstance(node, _Obj):
        return locked
    if _one_of(node.get("type"), _MACHINE_BLOCKS):
        return True
    return _apply_rules(node, marks)


def _leaf(path: tuple[str | int, ...], value: Any, conv: bool) -> _Value | None:
    if isinstance(value, _Num):
        if _BIG_INT.fullmatch(value):
            return _Value(path, str(value), conv, False, True)
        return None
    if isinstance(value, str):
        key = path[-1] if path else None
        structural = key in _STRUCTURAL_KEYS and _ENUM.fullmatch(value) is not None
        return _Value(path, value, conv, structural, False)
    return None


def _walk(root: Any, base: tuple[str | int, ...]) -> list[_Value]:
    if not isinstance(root, (_Obj, list)):
        leaf = _leaf(base, root, False)
        return [] if leaf is None else [leaf]
    out: list[_Value] = []
    marks: Marks = set()
    Frame = tuple[Iterator[tuple[int, str | int, Any]], int, tuple[str | int, ...], bool]
    stack: list[Frame] = [(_children(root), id(root), base, _enter(root, False, marks))]
    while stack:
        it, nid, path, locked = stack[-1]
        nxt = next(it, None)
        if nxt is None:
            stack.pop()
            continue
        pos, key, value = nxt
        child_path = (*path, key)
        if isinstance(value, (_Obj, list)):
            stack.append((_children(value), id(value), child_path, _enter(value, locked, marks)))
            continue
        conv = (nid, pos) in marks or (not locked and key in _PROFILE_KEYS)
        leaf = _leaf(child_path, value, conv)
        if leaf is not None:
            out.append(leaf)
    return out


def _segments(values: list[_Value], offset: int) -> list[Segment]:
    out: list[Segment] = []
    for i, v in enumerate(values):
        zone: Zone = "conversation" if v.conversation else "machine"
        opaque = not v.number and is_opaque(v.text)
        out.append(Segment(offset + i, v.text, zone, v.path, opaque, v.structural))
    return out


def _text_runs(body: str) -> list[tuple[str, Zone]]:
    runs: list[tuple[str, Zone]] = []
    fence: tuple[str, int] | None = None
    buf: list[str] = []
    current: Zone = "conversation"
    for _, start, end, stop in _lines(body):
        content = body[start:end]
        zone: Zone
        if fence is None:
            m = _FENCE_OPEN.match(content)
            if m and not (m.group(1)[0] == "`" and "`" in content[m.end() :]):
                fence = (m.group(1)[0], len(m.group(1)))
                zone = "machine"
            else:
                zone = "conversation"
        else:
            zone = "machine"
            m = _FENCE_CLOSE.fullmatch(content)
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= fence[1]:
                fence = None
        if buf and zone != current:
            runs.append(("".join(buf), current))
            buf = []
        current = zone
        buf.append(body[start:stop])
    if buf:
        runs.append(("".join(buf), current))
    return runs


def read_segments(text: str, fmt: Format) -> list[Segment]:
    _, body = _strip_bom(text)
    if fmt == "json":
        return _segments(_walk(_parse(body), ()), 0)
    if fmt == "jsonl":
        out: list[Segment] = []
        for line_no, start, end, _ in _lines(body):
            line = body[start:end]
            if not line.strip():
                continue
            ok, root = _try_parse(line)
            if ok:
                out.extend(_segments(_walk(root, (line_no,)), len(out)))
            else:
                out.append(Segment(len(out), line, "machine", (line_no,), False, False))
        return out
    if fmt == "text":
        return [Segment(i, t, z, (), False, False) for i, (t, z) in enumerate(_text_runs(body))]
    raise TranscriptFormatError(f"unknown format {fmt!r}")


def read_keys(text: str, fmt: Format) -> list[str]:
    _, body = _strip_bom(text)
    if fmt == "text":
        return []
    if fmt == "json":
        _parse(body)
        return [lit.value for lit in _tokenize(body) if lit.is_key]
    if fmt == "jsonl":
        keys: list[str] = []
        for _, start, end, _ in _lines(body):
            line = body[start:end]
            if line.strip() and _try_parse(line)[0]:
                keys.extend(lit.value for lit in _tokenize(line) if lit.is_key)
        return keys
    raise TranscriptFormatError(f"unknown format {fmt!r}")


def _encode(value: str, ascii_only: bool) -> str:
    return json.dumps(value, ensure_ascii=ascii_only)


def _same_shape(a: Any, b: Any, retyped: frozenset[int] = frozenset()) -> bool:
    stack = [(a, b)]
    ordinal = 0
    while stack:
        x, y = stack.pop()
        if type(x) is _Num and _BIG_INT.fullmatch(x):
            ordinal += 1
            if ordinal - 1 in retyped and type(y) is str:
                continue
        if type(x) is not type(y):
            return False
        if isinstance(x, _Obj):
            if [k for k, _ in x.pairs] != [k for k, _ in y.pairs]:
                return False
            pairs = zip([v for _, v in x.pairs], [v for _, v in y.pairs], strict=True)
            stack.extend(reversed(list(pairs)))
        elif isinstance(x, list):
            if len(x) != len(y):
                return False
            stack.extend(reversed(list(zip(x, y, strict=True))))
    return True


def _check_shape(before: str, after: str, where: str, retyped: frozenset[int]) -> None:
    ok, new = _try_parse(after)
    if not ok or not _same_shape(loads(before), new, retyped):
        raise TranscriptFormatError(f"splice changed the JSON structure{where}")


def _mismatch() -> TranscriptFormatError:
    return TranscriptFormatError("segments do not match the input")


def _splice_doc(
    doc: str, segments: list[Segment], offset: int, new_texts: dict[int, str], where: str
) -> tuple[str, int]:
    pieces: list[str] = []
    retyped: set[int] = set()
    numbers = 0
    last = 0
    k = offset
    for lit in _tokenize(doc):
        if lit.is_key:
            continue
        if k >= len(segments) or segments[k].text != lit.value:
            raise _mismatch()
        new = new_texts.get(k)
        if new is not None and new != lit.value:
            pieces.append(doc[last : lit.start])
            if lit.number:
                retyped.add(numbers)
                pieces.append(_encode(new, False))
            else:
                pieces.append(_encode(new, _has_u_escape(doc[lit.start : lit.end])))
            last = lit.end
        numbers += int(lit.number)
        k += 1
    if not pieces:
        return doc, k
    pieces.append(doc[last:])
    out = "".join(pieces)
    _check_shape(doc, out, where, frozenset(retyped))
    return out, k


def write(text: str, fmt: Format, segments: list[Segment], new_texts: dict[int, str]) -> str:
    bom, body = _strip_bom(text)
    for idx in new_texts:
        if not 0 <= idx < len(segments):
            raise TranscriptFormatError(f"no segment with index {idx}")
    if fmt == "text":
        runs = _text_runs(body)
        if [t for t, _ in runs] != [s.text for s in segments]:
            raise _mismatch()
        return bom + "".join(new_texts.get(i, t) for i, (t, _) in enumerate(runs))
    if fmt == "json":
        _parse(body)
        out, k = _splice_doc(body, segments, 0, new_texts, "")
        if k != len(segments):
            raise _mismatch()
        return bom + out
    if fmt != "jsonl":
        raise TranscriptFormatError(f"unknown format {fmt!r}")
    pieces: list[str] = [bom]
    k = 0
    for line_no, start, end, stop in _lines(body):
        line = body[start:end]
        if line.strip():
            if _try_parse(line)[0]:
                line, k = _splice_doc(line, segments, k, new_texts, f" on line {line_no}")
            else:
                if k >= len(segments) or segments[k].text != line:
                    raise _mismatch()
                new = new_texts.get(k, line)
                if new != line and ("\n" in new or new.count("\r") != line.count("\r")):
                    raise TranscriptFormatError(f"replacement for line {line_no} spans lines")
                line = new
                k += 1
        pieces.append(line)
        pieces.append(body[end:stop])
    if k != len(segments):
        raise _mismatch()
    return "".join(pieces)
