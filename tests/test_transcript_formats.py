from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from piigex.transcript import formats
from piigex.transcript.formats import (
    detect_format,
    is_opaque,
    read_keys,
    read_segments,
    write,
)
from piigex.transcript.segments import Segment, TranscriptFormatError

FIXTURES = Path(__file__).parent / "fixtures" / "transcripts"
B64_300 = "QUJD" * 75


def load(name: str) -> str:
    return (FIXTURES / name).read_bytes().decode("utf-8")


def conversation_paths(segs: list[Segment]) -> set[tuple[str | int, ...]]:
    return {s.key_path for s in segs if s.zone == "conversation"}


def by_path(segs: list[Segment]) -> dict[tuple[str | int, ...], Segment]:
    return {s.key_path: s for s in segs}


ALL_FIXTURES = [
    ("claude_code_session.jsonl", "jsonl"),
    ("codex_session.jsonl", "jsonl"),
    ("chatgpt_conversations.json", "json"),
    ("claude_ai_export.json", "json"),
    ("generic_messages.json", "json"),
    ("chat_log.md", "text"),
]


@pytest.mark.parametrize(("name", "fmt"), ALL_FIXTURES)
def test_fixture_detected_format(name: str, fmt: str) -> None:
    assert detect_format(load(name), name) == fmt


@pytest.mark.parametrize(("name", "fmt"), ALL_FIXTURES)
def test_fixture_round_trip_is_byte_identical(name: str, fmt: str) -> None:
    text = load(name)
    segs = read_segments(text, fmt)  # type: ignore[arg-type]
    assert [s.index for s in segs] == list(range(len(segs)))
    assert write(text, fmt, segs, {}) == text  # type: ignore[arg-type]
    same = {s.index: s.text for s in segs}
    assert write(text, fmt, segs, same) == text  # type: ignore[arg-type]


def test_detect_format_rules() -> None:
    one = '{"type": "user", "message": {"content": "hi"}}'
    assert detect_format(one) == "json"
    assert detect_format(one, "session.JSONL") == "jsonl"
    assert detect_format(one + "\n" + one + "\n") == "jsonl"
    assert detect_format(one + "\r\n\r\n" + one + "\r\n") == "jsonl"
    assert detect_format('{\n  "a": 1\n}\n') == "json"
    assert detect_format("[1]\n[2]\n") == "text"
    assert detect_format('"just a string"') == "json"
    assert detect_format("hello\nworld\n") == "text"
    assert detect_format("") == "text"
    assert detect_format("\ufeff" + '{"a": "b"}') == "json"
    assert detect_format("\ufeff" + one + "\n" + one) == "jsonl"
    broken_later = "\n".join([one] * 5 + ["not json"])
    assert detect_format(broken_later) == "jsonl"
    assert detect_format(one + "\nnot json\n") == "text"


def test_claude_code_zones_and_flags() -> None:
    segs = read_segments(load("claude_code_session.jsonl"), "jsonl")
    assert conversation_paths(segs) == {
        (1, "message", "content"),
        (2, "message", "content", 1, "text"),
        (4, "message", "content", 0, "text"),
        (8, "message", "content", 0, "text"),
    }
    p = by_path(segs)
    assert p[(1, "message", "content")].text.startswith("Hola, me llamo Marta")
    signature = p[(2, "message", "content", 0, "signature")]
    assert signature.opaque and len(signature.text) == 300
    assert signature.zone == "machine"
    assert p[(2, "message", "content", 0, "thinking")].zone == "machine"
    assert p[(4, "message", "content", 1, "source", "data")].opaque
    for line in range(1, 9):
        assert p[(line, "uuid")].opaque
        assert p[(line, "timestamp")].opaque
        assert p[(line, "sessionId")].opaque
        assert not p[(line, "cwd")].opaque
        assert p[(line, "cwd")].zone == "machine"
        assert p[(line, "type")].structural
        assert p[(line, "message", "role")].structural
    file_path = p[(2, "message", "content", 2, "input", "file_path")]
    assert file_path.text == "C:\\Users\\mnunez\\projects\\informe\\report.py"
    assert file_path.zone == "machine" and not file_path.opaque
    nested = p[(3, "message", "content", 0, "content", 0, "text")]
    assert "my name is Pedro Gil" in nested.text and nested.zone == "machine"
    generic_inside_tool = p[(3, "message", "content", 0, "content", 1, "content")]
    assert generic_inside_tool.zone == "machine"
    assert p[(5, "message", "content")].zone == "machine"
    assert p[(6, "message", "content")].zone == "machine"
    assert p[(7, "message", "content", 0, "text")].zone == "machine"
    assert p[(2, "message", "content", 0, "type")].structural
    assert not p[(2, "message", "content", 1, "text")].structural


def test_one_line_claude_code_object_read_as_json_gets_same_zones() -> None:
    lines = load("claude_code_session.jsonl").splitlines()
    for line_no, line in enumerate(lines, 1):
        as_json = read_segments(line, "json")
        as_jsonl = read_segments(line, "jsonl")
        assert [(s.zone, s.opaque, s.structural) for s in as_json] == [
            (s.zone, s.opaque, s.structural) for s in as_jsonl
        ]
        assert [(line_no, *s.key_path) for s in as_json] == [
            (line_no, *s.key_path[1:]) for s in as_jsonl
        ]
    first = read_segments(lines[0], "json")
    assert conversation_paths(first) == {("message", "content")}


def test_codex_zones() -> None:
    segs = read_segments(load("codex_session.jsonl"), "jsonl")
    assert conversation_paths(segs) == {
        (2, "payload", "content", 0, "text"),
        (6, "payload", "content", 0, "text"),
    }
    p = by_path(segs)
    assert p[(3, "payload", "encrypted_content")].opaque
    assert p[(4, "payload", "arguments")].zone == "machine"
    assert p[(7, "payload", "message")].zone == "machine"
    assert p[(1, "payload", "cwd")].text == "/home/mnunez/repo"


def test_chatgpt_zones() -> None:
    segs = read_segments(load("chatgpt_conversations.json"), "json")
    assert conversation_paths(segs) == {
        (0, "mapping", "ctx", "message", "metadata", "user_context_message_data", key)
        for key in ("about_user_message", "about_model_message")
    } | {
        (0, "mapping", "u1", "message", "content", "parts", 0),
        (0, "mapping", "a1", "message", "content", "parts", 0),
    }
    p = by_path(segs)
    assert p[(0, "mapping", "t1", "message", "content", "parts", 0)].zone == "machine"
    assert p[(0, "mapping", "sys", "message", "content", "parts", 0)].zone == "machine"
    assert p[(0, "conversation_id")].opaque
    assert p[(0, "mapping", "u1", "message", "author", "role")].structural


def test_claude_ai_zones() -> None:
    segs = read_segments(load("claude_ai_export.json"), "json")
    assert conversation_paths(segs) == {
        (0, "chat_messages", 0, "text"),
        (0, "chat_messages", 0, "content", 0, "text"),
        (0, "chat_messages", 1, "text"),
        (0, "chat_messages", 1, "content", 0, "text"),
    }
    p = by_path(segs)
    assert p[(0, "chat_messages", 0, "attachments", 0, "extracted_content")].zone == "machine"
    assert p[(0, "chat_messages", 1, "content", 1, "input", "query")].zone == "machine"
    assert p[(0, "chat_messages", 1, "content", 2, "content", 0, "text")].zone == "machine"
    assert p[(0, "created_at")].opaque
    assert p[(0, "chat_messages", 0, "sender")].zone == "machine"


def test_generic_messages_zones() -> None:
    segs = read_segments(load("generic_messages.json"), "json")
    assert conversation_paths(segs) == {("messages", i, "content") for i in (1, 2, 4)}
    p = by_path(segs)
    assert p[("messages", 0, "content")].zone == "machine"
    assert p[("messages", 3, "content")].zone == "machine"
    assert p[("messages", 5, "content", 0, "text")].zone == "machine"


def test_generic_user_message_with_injected_tag_is_machine() -> None:
    text = json.dumps(
        [
            {"role": "user", "content": "<system-reminder>x</system-reminder>"},
            {"role": "assistant", "content": "<command-name>ok"},
        ]
    )
    segs = read_segments(text, "json")
    assert [s.zone for s in segs if s.key_path[-1] == "content"] == ["machine", "conversation"]


def test_machine_block_vetoes_nested_shapes() -> None:
    text = json.dumps(
        {
            "type": "tool_use",
            "input": {"messages": [{"role": "user", "content": "my name is Nested Shape"}]},
            "about_user_message": "inside a tool block",
        }
    )
    assert conversation_paths(read_segments(text, "json")) == set()


def test_text_segments_and_fences() -> None:
    text = load("chat_log.md")
    segs = read_segments(text, "text")
    assert "".join(s.text for s in segs) == text
    assert [s.zone for s in segs] == [
        "conversation",
        "machine",
        "conversation",
        "machine",
        "conversation",
    ]
    assert all(s.key_path == () and not s.opaque and not s.structural for s in segs)
    fence1 = segs[1].text.splitlines()
    assert fence1[0] == "```python" and fence1[-1] == "```"
    assert "Inside Fence" in segs[1].text
    fence2 = segs[3].text.splitlines()
    assert fence2[0] == "~~~~" and fence2[-1] == "~~~~"
    assert "still fenced" in segs[3].text
    assert "inline" in segs[4].text


def test_text_unclosed_fence_and_inline_backticks() -> None:
    text = "a\n```not a fence``` here\nb\r\n   ```\ncode\r\n"
    segs = read_segments(text, "text")
    assert [s.zone for s in segs] == ["conversation", "machine"]
    assert segs[0].text == "a\n```not a fence``` here\nb\r\n"
    assert "".join(s.text for s in segs) == text


def test_text_write_replaces_runs_and_keeps_bom() -> None:
    text = "\ufeffMarta: hi\r\n```\nmnunez\n```\nbye"
    segs = read_segments(text, "text")
    assert segs[0].text == "Marta: hi\r\n"
    out = write(text, "text", segs, {0: "{{PERSON_1}}: hi\r\n"})
    assert out == "\ufeff{{PERSON_1}}: hi\r\n```\nmnunez\n```\nbye"


def test_empty_inputs() -> None:
    assert read_segments("", "text") == []
    assert write("", "text", [], {}) == ""
    assert read_segments("", "jsonl") == []
    assert write("\n\n", "jsonl", [], {}) == "\n\n"
    assert read_keys("", "jsonl") == []


def test_replace_selected_values_changes_only_those_literals() -> None:
    text = load("claude_code_session.jsonl")
    segs = read_segments(text, "jsonl")
    p = by_path(segs)
    content = p[(1, "message", "content")]
    file_path = p[(2, "message", "content", 2, "input", "file_path")]
    new = {
        content.index: "Hola, me llamo {{PERSON_1}}. Can you fix the report?",
        file_path.index: "C:\\Users\\{{USER_1}}\\projects\\informe\\report.py",
    }
    out = write(text, "jsonl", segs, new)
    expected = text.replace(
        json.dumps(content.text, ensure_ascii=False),
        json.dumps(new[content.index], ensure_ascii=False),
        1,
    ).replace(
        json.dumps(file_path.text, ensure_ascii=False),
        json.dumps(new[file_path.index], ensure_ascii=False),
        1,
    )
    assert out == expected
    assert out.count("mnunez") == text.count("mnunez") - 1
    after = read_segments(out, "jsonl")
    assert [s.index for s in after if s.text != segs[s.index].text] == sorted(new)
    sig = p[(2, "message", "content", 0, "signature")].text
    assert out.count(sig) == 1


def test_unchanged_replacement_keeps_original_escapes() -> None:
    text = '{"a": "Jos\\u00e9 \\/ x"}'
    segs = read_segments(text, "json")
    assert segs[0].text == "José / x"
    assert write(text, "json", segs, {0: "José / x"}) == text


def test_unicode_escape_style_preserved() -> None:
    text = '{"a": "Jos\\u00e9 Ruiz", "b": "plain", "c": "C:\\\\users\\\\x"}'
    segs = read_segments(text, "json")
    assert [s.text for s in segs] == ["José Ruiz", "plain", "C:\\users\\x"]
    out = write(text, "json", segs, {0: "José {{PERSON_1}}", 1: "é", 2: "C:\\users\\ñ"})
    assert out == '{"a": "Jos\\u00e9 {{PERSON_1}}", "b": "é", "c": "C:\\\\users\\\\ñ"}'


def test_surrogate_pair_decoding() -> None:
    text = '["\\ud834\\udd1e clef", "x"]'
    segs = read_segments(text, "json")
    assert segs[0].text == "\U0001d11e clef"
    out = write(text, "json", segs, {1: "y"})
    assert out == '["\\ud834\\udd1e clef", "y"]'


def test_bom_and_crlf_preserved_in_jsonl() -> None:
    line1 = '{"type": "user", "message": {"role": "user", "content": "I am Marta"}}'
    line2 = '{"cwd": "/home/mnunez/x"}'
    text = "\ufeff" + line1 + "\r\n" + line2 + "\r\n"
    assert detect_format(text) == "jsonl"
    segs = read_segments(text, "jsonl")
    assert all("\ufeff" not in s.text for s in segs)
    assert segs[0].key_path == (1, "type")
    target = by_path(segs)[(2, "cwd")]
    out = write(text, "jsonl", segs, {target.index: "/home/{{USER_1}}/x"})
    assert out == "\ufeff" + line1 + "\r\n" + '{"cwd": "/home/{{USER_1}}/x"}' + "\r\n"
    assert write(text, "jsonl", segs, {}) == text


def test_bom_preserved_in_json() -> None:
    text = '\ufeff{\r\n  "a": "x",\r\n  "n": 1.50\r\n}\r\n'
    segs = read_segments(text, "json")
    assert segs[0].text == "x"
    assert write(text, "json", segs, {0: "y"}) == '\ufeff{\r\n  "a": "y",\r\n  "n": 1.50\r\n}\r\n'


def test_duplicate_keys_preserved() -> None:
    text = '{"a": "x", "a": "y", "role": "user", "content": "hi"}'
    segs = read_segments(text, "json")
    assert [(s.key_path, s.text) for s in segs] == [
        (("a",), "x"),
        (("a",), "y"),
        (("role",), "user"),
        (("content",), "hi"),
    ]
    assert segs[3].zone == "conversation"
    assert read_keys(text, "json") == ["a", "a", "role", "content"]
    assert (
        write(text, "json", segs, {1: "z"})
        == '{"a": "x", "a": "z", "role": "user", "content": "hi"}'
    )


def test_nested_json_inside_string_is_text() -> None:
    inner = json.dumps({"name": "Marta", "path": "C:\\Users\\mnunez"})
    text = json.dumps({"content": inner})
    segs = read_segments(text, "json")
    assert len(segs) == 1 and segs[0].text == inner
    assert read_keys(text, "json") == ["content"]
    out = write(text, "json", segs, {0: inner.replace("mnunez", "{{USER_1}}")})
    assert json.loads(json.loads(out)["content"])["path"] == "C:\\Users\\{{USER_1}}"


def test_containers_scalars_and_whitespace() -> None:
    text = (
        '{ "a" : [ 1 , -2.5e3 , true , false , null , "s" , { "b" : [ "t" ] } , [] ] ,\n\t"c":"u" }'
    )
    segs = read_segments(text, "json")
    assert [(s.key_path, s.text) for s in segs] == [
        (("a", 5), "s"),
        (("a", 6, "b", 0), "t"),
        (("c",), "u"),
    ]
    assert read_keys(text, "json") == ["a", "b", "c"]
    out = write(text, "json", segs, {1: "T"})
    assert out == text.replace('"t"', '"T"')


def test_top_level_scalars() -> None:
    segs = read_segments('"hello"', "json")
    assert segs == [Segment(0, "hello", "machine", (), False, False)]
    assert write('"hello"', "json", segs, {0: "bye"}) == '"bye"'
    assert read_segments("42", "json") == []
    jl = '"a line"\n7\n'
    segs = read_segments(jl, "jsonl")
    assert [(s.key_path, s.text) for s in segs] == [((1,), "a line")]


def test_broken_jsonl_line_is_one_machine_segment() -> None:
    good = '{"type": "user", "message": {"role": "user", "content": "hi"}}'
    bad = '{"type": "user", "message": "my name is Broken Line, C:\\Users\\mnunez'
    text = good + "\r\n" + bad + "\r\n" + good + "\n"
    segs = read_segments(text, "jsonl")
    broken = [s for s in segs if s.key_path == (2,)]
    assert broken == [Segment(broken[0].index, bad, "machine", (2,), False, False)]
    assert [s.key_path[0] for s in segs].count(3) == 3
    new_bad = bad.replace("mnunez", "{{USER_1}}")
    out = write(text, "jsonl", segs, {broken[0].index: new_bad})
    assert out == good + "\r\n" + new_bad + "\r\n" + good + "\n"
    assert read_keys(text, "jsonl") == ["type", "message", "role", "content"] * 2
    with pytest.raises(TranscriptFormatError, match="spans lines"):
        write(text, "jsonl", segs, {broken[0].index: "a\nb"})


def test_opaque_is_by_shape_not_key() -> None:
    text = json.dumps(
        {
            "customer_id": "GB29NWBK60161331926819",
            "data": "short text",
            "signature": "A" * 40,
            "blob": B64_300,
            "id": "3F2A9C1E-7B4D-4E8A-9C2F-1A2B3C4D5E6F",
            "at": "2026-11-02T09:15:00.123+01:00",
            "img": "data:image/png;base64," + B64_300,
        }
    )
    flags = {s.key_path[0]: s.opaque for s in read_segments(text, "json")}
    assert flags == {
        "customer_id": False,
        "data": False,
        "signature": False,
        "blob": True,
        "id": True,
        "at": True,
        "img": True,
    }


@pytest.mark.parametrize(
    "value",
    [
        "3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f",
        "2026-11-02T09:15:00Z",
        "2026-11-02 09:15",
        "2026-11-02T09:15:00.000000+00:00",
        "2026-11-02T09:15:00-0500",
        "A" * 200,
        "a-b_c/d+e=" * 25,
        "data:,hello",
        "data:text/plain;charset=utf-8,hola",
        "data:image/png;base64,iVBORw0KGgo=",
    ],
)
def test_opaque_values(value: str) -> None:
    assert is_opaque(value)


@pytest.mark.parametrize(
    "value",
    [
        "A" * 199,
        "A" * 40,
        "A" * 150 + " " + "A" * 150,
        "A" * 150 + "\n" + "A" * 150,
        "A" * 150 + "." + "A" * 150,
        "3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6",
        "id 3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f",
        "2026-11-02",
        "on 2026-11-02T09:15:00Z",
        "data: my DNI is 12345678Z",
        "data:text/plain,hello world",
        "GB29NWBK60161331926819",
        "",
    ],
)
def test_not_opaque_values(value: str) -> None:
    assert not is_opaque(value)


def test_forced_json_on_malformed_input_reports_line_and_column() -> None:
    with pytest.raises(TranscriptFormatError, match=r"line 3, column 1"):
        read_segments('{\n  "a":\n}', "json")
    with pytest.raises(TranscriptFormatError, match=r"line 1, column"):
        write('{"a": ', "json", [], {})
    with pytest.raises(TranscriptFormatError, match=r"line 2"):
        read_keys('[\n"a" "b"]', "json")


def test_deep_nesting_is_a_format_error() -> None:
    with pytest.raises(TranscriptFormatError):
        read_segments("[" * 200_000 + "]" * 200_000, "json")


def test_unknown_format_rejected() -> None:
    for fn in (lambda: read_segments("x", "yaml"), lambda: read_keys("x", "yaml")):  # type: ignore[arg-type]
        with pytest.raises(TranscriptFormatError, match="unknown format"):
            fn()
    with pytest.raises(TranscriptFormatError, match="unknown format"):
        write("x", "yaml", [], {})  # type: ignore[arg-type]


def test_write_validates_indices_and_segments() -> None:
    text = '{"a": "x"}'
    segs = read_segments(text, "json")
    with pytest.raises(TranscriptFormatError, match="no segment"):
        write(text, "json", segs, {5: "y"})
    stale = [Segment(0, "other", "machine", ("a",), False, False)]
    with pytest.raises(TranscriptFormatError, match="do not match"):
        write(text, "json", stale, {})
    extra = [*segs, Segment(1, "z", "machine", ("b",), False, False)]
    with pytest.raises(TranscriptFormatError, match="do not match"):
        write(text, "json", extra, {})
    with pytest.raises(TranscriptFormatError, match="do not match"):
        write("a\n```\nb\n", "text", [], {})
    jl = '{"a": "x"}\nbroken\n'
    jsegs = read_segments(jl, "jsonl")
    with pytest.raises(TranscriptFormatError, match="do not match"):
        write(jl, "jsonl", jsegs[:1], {})
    with pytest.raises(TranscriptFormatError, match="do not match"):
        write(jl, "jsonl", [*jsegs, Segment(2, "q", "machine", (3,), False, False)], {})


@pytest.mark.parametrize("bad", ["1", '"a", "b"', "[]", '{"k": "v"}'])
def test_structure_check_rejects_bad_splice(monkeypatch: pytest.MonkeyPatch, bad: str) -> None:
    monkeypatch.setattr(formats, "_encode", lambda value, ascii_only: bad)
    text = '{"list": ["x", "y"], "k": "v"}'
    segs = read_segments(text, "json")
    with pytest.raises(TranscriptFormatError, match="structure"):
        write(text, "json", segs, {0: "changed"})
    jl = '{"a": "x"}\n{"b": ["y"]}\n'
    jsegs = read_segments(jl, "jsonl")
    with pytest.raises(TranscriptFormatError, match="structure on line 2"):
        write(jl, "jsonl", jsegs, {1: "changed"})


def test_structure_check_rejects_unparsable_output(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(formats, "_encode", lambda value, ascii_only: '"open')
    text = '{"a": "x"}'
    with pytest.raises(TranscriptFormatError, match="structure"):
        write(text, "json", read_segments(text, "json"), {0: "y"})


def test_tokenizer_errors_on_invalid_raw_text() -> None:
    with pytest.raises(TranscriptFormatError, match="unterminated"):
        list(formats._tokenize('["abc\\"'))
    with pytest.raises(TranscriptFormatError, match="unbalanced"):
        list(formats._tokenize("]"))
    with pytest.raises(TranscriptFormatError, match="unexpected"):
        list(formats._tokenize("[\x0c]"))


def test_tokenizer_reports_keys_paths_and_spans() -> None:
    text = '{"k\\"q": {"n": ["a\\\\", "b\\u0041"]}, "z": ""}'
    lits = list(formats._tokenize(text, (9,)))
    assert [(lit.is_key, lit.path, lit.value) for lit in lits] == [
        (True, (9, 'k"q'), 'k"q'),
        (True, (9, 'k"q', "n"), "n"),
        (False, (9, 'k"q', "n", 0), "a\\"),
        (False, (9, 'k"q', "n", 1), "bA"),
        (True, (9, "z"), "z"),
        (False, (9, "z"), ""),
    ]
    for lit in lits:
        assert json.loads(text[lit.start : lit.end]) == lit.value
    raws = [text[lit.start : lit.end] for lit in lits]
    assert [formats._has_u_escape(r) for r in raws] == [False, False, False, True, False, False]


def test_backslash_heavy_literal_is_linear() -> None:
    raw = json.dumps(["\\" * 400_000 + '"' * 400_000])
    start = time.perf_counter()
    segs = read_segments(raw, "json")
    assert write(raw, "json", segs, {0: "x"}) == '["x"]'
    assert time.perf_counter() - start < 2.0


def test_five_megabyte_jsonl_tokenizes_quickly() -> None:
    lines = []
    for i in range(2_000):
        lines.append(
            json.dumps(
                {
                    "type": "user" if i % 2 else "assistant",
                    "uuid": f"00000000-0000-4000-8000-{i:012d}",
                    "timestamp": "2026-11-02T09:15:00.000Z",
                    "cwd": "C:\\Users\\mnunez\\repo",
                    "message": {
                        "role": "user",
                        "content": [
                            {"type": "text", "text": "Hola Marta, " * 100 + "\u00e9" * 50},
                            {"type": "thinking", "thinking": "x" * 500, "signature": B64_300},
                            {"type": "tool_use", "input": {"file_path": "C:\\Users\\mnunez\\a.py"}},
                            {"type": "tool_result", "content": "line\n" * 200},
                        ],
                    },
                },
                ensure_ascii=bool(i % 3),
            )
        )
    text = "\n".join(lines) + "\n"
    assert len(text.encode("utf-8")) > 5_000_000
    start = time.perf_counter()
    assert detect_format(text) == "jsonl"
    segs = read_segments(text, "jsonl")
    keys = read_keys(text, "jsonl")
    targets = {s.index: s.text.replace("mnunez", "{{USER_1}}") for s in segs if "mnunez" in s.text}
    out = write(text, "jsonl", segs, targets)
    elapsed = time.perf_counter() - start
    assert elapsed < 5.0, elapsed
    assert len(keys) > len(segs) > 20_000
    assert "mnunez" not in out
    assert out.count("\n") == text.count("\n")


def test_shape_rules_tolerate_odd_values() -> None:
    text = json.dumps(
        [
            {"type": "user", "message": {"role": "user"}, "note": "n1"},
            {"type": "response_item", "payload": {"role": "user", "content": "plain"}},
            {
                "mapping": {
                    "a": {"message": {"author": {"role": "user"}, "content": {"parts": "p"}}}
                }
            },
            {"mapping": {"b": "not a node", "c": {"message": {"author": "user", "content": {}}}}},
            {"chat_messages": ["loose", {"content": [{"type": "text", "text": "block"}]}]},
        ]
    )
    segs = read_segments(text, "json")
    assert conversation_paths(segs) == {(4, "chat_messages", 1, "content", 0, "text")}
    assert read_keys(text, "text") == []


def test_jsonl_blank_lines_are_kept() -> None:
    text = '{"a": "x"}\n\n   \n{"b": "y"}'
    segs = read_segments(text, "jsonl")
    assert [s.key_path for s in segs] == [(1, "a"), (4, "b")]
    assert write(text, "jsonl", segs, {1: "z"}) == '{"a": "x"}\n\n   \n{"b": "z"}'


def test_same_shape_compares_keys_in_order() -> None:
    assert not formats._same_shape(formats._loads('{"a": 1}'), formats._loads('{"b": 1}'))
    assert not formats._same_shape(
        formats._loads('{"a": 1, "b": 2}'), formats._loads('{"b": 2, "a": 1}')
    )
    assert formats._same_shape(formats._loads('{"a": ["x"]}'), formats._loads('{"a": ["y"]}'))
    assert list(formats._tokenize(", 1")) == []
