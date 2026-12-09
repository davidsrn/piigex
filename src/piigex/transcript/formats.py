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
    r"data:(?:[\w.+-]+/[\w.+-]+)?(?:;[\w.+-]+(?:=[^;,\s]*)?)*,\S*",
    re.ASCII,
)
_BASE64_MIN = 200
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
)
_PROFILE_KEYS = frozenset({"about_user_message", "about_model_message"})
_CC_TYPES = frozenset({"user", "assistant"})
_CHAT_ROLES = frozenset({"user", "assistant"})
_GENERIC_ROLES = frozenset({"user", "human", "assistant"})
_CODEX_TEXT_TYPES = frozenset({"input_text", "output_text"})
_TEXT_TYPES = frozenset({"text"})


class _Obj:
    __slots__ = ("pairs", "index")

    def __init__(self, pairs: list[tuple[str, Any]]) -> None:
        self.pairs = pairs
        self.index = {k: i for i, (k, _) in enumerate(pairs)}

    def get(self, key: str) -> Any:
        i = self.index.get(key)
        return None if i is None else self.pairs[i][1]


class _Lit(NamedTuple):
    start: int
    end: int
    is_key: bool
    path: tuple[str | int, ...]
    value: str


class _Value(NamedTuple):
    path: tuple[str | int, ...]
    text: str
    conversation: bool
    structural: bool


def _strip_bom(text: str) -> tuple[str, str]:
    if text.startswith(BOM):
        return BOM, text[1:]
    return "", text


def _loads(text: str) -> Any:
    return json.loads(text, object_pairs_hook=_Obj)


def _parse(text: str) -> Any:
    try:
        return _loads(text)
    except json.JSONDecodeError as exc:
        raise TranscriptFormatError(
            f"invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc
    except RecursionError as exc:
        raise TranscriptFormatError("invalid JSON: nesting too deep") from exc


def _try_parse(text: str) -> tuple[bool, Any]:
    try:
        return True, _loads(text)
    except (json.JSONDecodeError, RecursionError):
        return False, None


def is_opaque(value: str) -> bool:
    if _UUID.fullmatch(value) or _ISO_TS.fullmatch(value):
        return True
    if len(value) >= _BASE64_MIN and _BASE64.fullmatch(value):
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
    nonempty: list[str] = []
    for _, start, end, _ in _lines(body):
        line = body[start:end]
        if line.strip():
            nonempty.append(line)
            if len(nonempty) == 5:
                break
    head = nonempty
    jsonl_ext = filename is not None and filename.lower().endswith(".jsonl")
    if head and (len(nonempty) >= 2 or jsonl_ext):
        ok = True
        for line in head:
            parsed, obj = _try_parse(line)
            if not parsed or not isinstance(obj, _Obj):
                ok = False
                break
        if ok:
            return "jsonl"
    parsed, _ = _try_parse(body)
    return "json" if parsed else "text"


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
                yield _Lit(i, end, True, base + tuple(path), value)
            else:
                yield _Lit(i, end, False, base + tuple(path), value)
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
            i = m.end()


def _injected(text: str) -> bool:
    return text.lstrip().startswith(_INJECTED_TAGS)


def _mark_text_children(
    content: Any, types: frozenset[str], user: bool, marks: set[tuple[int, int]]
) -> None:
    if not isinstance(content, list):
        return
    for child in content:
        if not isinstance(child, _Obj) or child.get("type") not in types:
            continue
        text = child.get("text")
        if isinstance(text, str) and not (user and _injected(text)):
            marks.add((id(child), child.index["text"]))


def _apply_rules(obj: _Obj, marks: set[tuple[int, int]]) -> bool:
    claimed = False
    kind = obj.get("type")
    message = obj.get("message")
    if kind in _CC_TYPES and isinstance(message, _Obj):
        claimed = True
        if obj.get("isMeta") is not True:
            user = kind == "user"
            content = message.get("content")
            if isinstance(content, str):
                if not (user and _injected(content)):
                    marks.add((id(message), message.index["content"]))
            else:
                _mark_text_children(content, _TEXT_TYPES, user, marks)
    if kind == "response_item":
        claimed = True
        payload = obj.get("payload")
        if isinstance(payload, _Obj) and payload.get("role") in _CHAT_ROLES:
            _mark_text_children(payload.get("content"), _CODEX_TEXT_TYPES, False, marks)
    mapping = obj.get("mapping")
    if isinstance(mapping, _Obj):
        for _, node in mapping.pairs:
            msg = node.get("message") if isinstance(node, _Obj) else None
            if not isinstance(msg, _Obj):
                continue
            author = msg.get("author")
            role = author.get("role") if isinstance(author, _Obj) else None
            content = msg.get("content")
            if role not in _CHAT_ROLES or not isinstance(content, _Obj):
                continue
            parts = content.get("parts")
            if isinstance(parts, list):
                for j, part in enumerate(parts):
                    if isinstance(part, str):
                        marks.add((id(parts), j))
    chat = obj.get("chat_messages")
    if isinstance(chat, list):
        for item in chat:
            if not isinstance(item, _Obj):
                continue
            if isinstance(item.get("text"), str):
                marks.add((id(item), item.index["text"]))
            _mark_text_children(item.get("content"), _TEXT_TYPES, False, marks)
    if not claimed:
        role = obj.get("role")
        content = obj.get("content")
        user = role != "assistant"
        if (
            role in _GENERIC_ROLES
            and isinstance(content, str)
            and not (user and _injected(content))
        ):
            marks.add((id(obj), obj.index["content"]))
    return claimed


def _children(node: Any) -> Iterator[tuple[int, str | int, Any]]:
    if isinstance(node, _Obj):
        return ((i, k, v) for i, (k, v) in enumerate(node.pairs))
    return ((i, i, v) for i, v in enumerate(node))


def _enter(node: Any, locked: bool, marks: set[tuple[int, int]]) -> bool:
    if locked or not isinstance(node, _Obj):
        return locked
    if node.get("type") in _MACHINE_BLOCKS:
        return True
    return _apply_rules(node, marks)


def _walk(root: Any, base: tuple[str | int, ...]) -> list[_Value]:
    if isinstance(root, str):
        return [_Value(base, root, False, False)]
    if not isinstance(root, (_Obj, list)):
        return []
    out: list[_Value] = []
    marks: set[tuple[int, int]] = set()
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
        if isinstance(value, str):
            conv = (nid, pos) in marks or (not locked and key in _PROFILE_KEYS)
            out.append(_Value(child_path, value, conv, key in _STRUCTURAL_KEYS))
        elif isinstance(value, (_Obj, list)):
            stack.append((_children(value), id(value), child_path, _enter(value, locked, marks)))
    return out


def _segments(values: list[_Value], offset: int) -> list[Segment]:
    out: list[Segment] = []
    for i, v in enumerate(values):
        zone: Zone = "conversation" if v.conversation else "machine"
        out.append(Segment(offset + i, v.text, zone, v.path, is_opaque(v.text), v.structural))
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


def _same_shape(a: Any, b: Any) -> bool:
    stack = [(a, b)]
    while stack:
        x, y = stack.pop()
        if type(x) is not type(y):
            return False
        if isinstance(x, _Obj):
            if [k for k, _ in x.pairs] != [k for k, _ in y.pairs]:
                return False
            stack.extend(zip([v for _, v in x.pairs], [v for _, v in y.pairs], strict=True))
        elif isinstance(x, list):
            if len(x) != len(y):
                return False
            stack.extend(zip(x, y, strict=True))
    return True


def _check_shape(before: str, after: str, where: str) -> None:
    ok, new = _try_parse(after)
    if not ok or not _same_shape(_loads(before), new):
        raise TranscriptFormatError(f"splice changed the JSON structure{where}")


def _mismatch() -> TranscriptFormatError:
    return TranscriptFormatError("segments do not match the input")


def _splice_doc(
    doc: str, segments: list[Segment], offset: int, new_texts: dict[int, str]
) -> tuple[str, int]:
    pieces: list[str] = []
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
            pieces.append(_encode(new, _has_u_escape(doc[lit.start : lit.end])))
            last = lit.end
        k += 1
    if not pieces:
        return doc, k
    pieces.append(doc[last:])
    return "".join(pieces), k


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
        out, k = _splice_doc(body, segments, 0, new_texts)
        if k != len(segments):
            raise _mismatch()
        if out is not body:
            _check_shape(body, out, "")
        return bom + out
    if fmt != "jsonl":
        raise TranscriptFormatError(f"unknown format {fmt!r}")
    pieces: list[str] = [bom]
    k = 0
    for line_no, start, end, stop in _lines(body):
        line = body[start:end]
        if line.strip():
            if _try_parse(line)[0]:
                new_line, k = _splice_doc(line, segments, k, new_texts)
                if new_line is not line:
                    _check_shape(line, new_line, f" on line {line_no}")
                line = new_line
            else:
                if k >= len(segments) or segments[k].text != line:
                    raise _mismatch()
                new = new_texts.get(k, line)
                if "\n" in new or "\r" in new:
                    raise TranscriptFormatError(f"replacement for line {line_no} spans lines")
                line = new
                k += 1
        pieces.append(line)
        pieces.append(body[end:stop])
    if k != len(segments):
        raise _mismatch()
    return "".join(pieces)
