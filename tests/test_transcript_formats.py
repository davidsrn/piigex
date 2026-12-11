from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import random
import time
from pathlib import Path
from typing import cast

import pytest

from piigex.transcript import formats
from piigex.transcript.formats import (
    detect_format,
    is_opaque,
    read_keys,
    read_segments,
    write,
)
from piigex.transcript.segments import Format, Segment, TranscriptFormatError

FIXTURES = Path(__file__).parent / "fixtures" / "transcripts"
_BLOB = b"".join(hashlib.sha256(bytes([i])).digest() for i in range(7))
B64_300 = base64.b64encode(_BLOB).decode()
B64URL_300 = base64.urlsafe_b64encode(_BLOB).decode()


def load(name: str) -> str:
    return (FIXTURES / name).read_bytes().decode("utf-8")


def conversation_paths(segs: list[Segment]) -> set[tuple[str | int, ...]]:
    return {s.key_path for s in segs if s.zone == "conversation"}


def by_path(segs: list[Segment]) -> dict[tuple[str | int, ...], Segment]:
    return {s.key_path: s for s in segs}


ALL_FIXTURES: list[tuple[str, Format]] = [
    ("claude_code_session.jsonl", "jsonl"),
    ("codex_session.jsonl", "jsonl"),
    ("chatgpt_conversations.json", "json"),
    ("claude_ai_export.json", "json"),
    ("generic_messages.json", "json"),
    ("chat_log.md", "text"),
]


@pytest.mark.parametrize(("name", "fmt"), ALL_FIXTURES)
def test_fixture_detected_format(name: str, fmt: Format) -> None:
    assert detect_format(load(name), name) == fmt


@pytest.mark.parametrize(("name", "fmt"), ALL_FIXTURES)
def test_fixture_round_trip_is_byte_identical(name: str, fmt: Format) -> None:
    text = load(name)
    segs = read_segments(text, fmt)
    assert [s.index for s in segs] == list(range(len(segs)))
    assert write(text, fmt, segs, {}) == text
    same = {s.index: s.text for s in segs}
    assert write(text, fmt, segs, same) == text


def test_detect_format_rules() -> None:
    one = '{"type": "user", "message": {"content": "hi"}}'
    assert detect_format(one) == "json"
    assert detect_format(one, "session.JSONL") == "jsonl"
    assert detect_format(one + "\n" + one + "\n") == "jsonl"
    assert detect_format(one + "\r\n\r\n" + one + "\r\n") == "jsonl"
    assert detect_format('{\n  "a": 1\n}\n') == "json"
    assert detect_format("[1]\n[2]\n") == "text"
    assert detect_format('"just a string"') == "text"
    assert detect_format("hello\nworld\n") == "text"
    assert detect_format("") == "text"
    assert detect_format("\ufeff" + '{"a": "b"}') == "json"
    assert detect_format("\ufeff" + one + "\n" + one) == "jsonl"
    broken_later = "\n".join([one] * 5 + ["not json"])
    assert detect_format(broken_later) == "jsonl"
    assert detect_format(one + "\nnot json\n") == "text"
    assert detect_format(one + "\nnot json\n" + one + "\n") == "jsonl"
    assert detect_format("junk\n" + one + "\n" + one + "\njunk\n") == "text"
    assert detect_format("junk\n" + one + "\n" + one + "\n" + one + "\njunk\n") == "jsonl"
    assert detect_format(one + "\n" + one, "a.json") == "jsonl"
    assert detect_format("not json\n", "a.jsonl") == "jsonl"
    assert detect_format('{\n  "a": 1\n}\n', "a.jsonl") == "json"
    assert detect_format(one + "\n", "a.jsonl") == "jsonl"
    assert detect_format('{"a": 1}\n{"b": 2}\n[3]\n[4]\n') == "text"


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
    assert conversation_paths(segs) == {("messages", i, "content") for i in (1, 2, 4)} | {
        ("messages", 5, "content", 0, "text")
    }
    p = by_path(segs)
    assert p[("messages", 0, "content")].zone == "machine"
    assert p[("messages", 3, "content")].zone == "machine"
    assert p[("messages", 5, "content", 0, "type")].zone == "machine"


@pytest.mark.parametrize("role", ["user", "human", "assistant"])
def test_generic_content_blocks_are_conversation(role: str) -> None:
    content = [
        "bare string",
        {"type": "text", "text": "a"},
        {"type": "input_text", "text": "b"},
        {"type": "output_text", "text": "c"},
        {"type": "text", "text": {"value": "not a string"}},
        {"type": "image_url", "image_url": {"url": "https://example.com/x.png"}},
        {"type": "refusal", "refusal": "no"},
        {"type": "tool_result", "content": [{"type": "text", "text": "tool"}]},
        {"type": "tool_use", "input": {"text": "x"}},
        {"type": "thinking", "thinking": "hmm"},
        [{"type": "text", "text": "nested list"}],
    ]
    text = json.dumps({"messages": [{"role": role, "content": content}]})
    base = ("messages", 0, "content")
    assert conversation_paths(read_segments(text, "json")) == {
        (*base, 0),
        (*base, 1, "text"),
        (*base, 2, "text"),
        (*base, 3, "text"),
    }


@pytest.mark.parametrize("role", ["system", "developer", "tool"])
def test_generic_content_blocks_outside_chat_roles_are_machine(role: str) -> None:
    text = json.dumps([{"role": role, "content": ["bare", {"type": "text", "text": "a"}]}])
    assert conversation_paths(read_segments(text, "json")) == set()


def test_generic_content_blocks_check_tags_per_block() -> None:
    blocks = [
        "<system-reminder>x</system-reminder>",
        {"type": "text", "text": "<environment_context>x"},
        {"type": "text", "text": "my name is Ana Ruiz"},
        "plain",
    ]
    text = json.dumps(
        [{"role": "user", "content": blocks}, {"role": "assistant", "content": blocks}]
    )
    assert conversation_paths(read_segments(text, "json")) == {
        (0, "content", 2, "text"),
        (0, "content", 3),
        (1, "content", 0),
        (1, "content", 1, "text"),
        (1, "content", 2, "text"),
        (1, "content", 3),
    }


def test_old_codex_message_lines_keep_injected_context_machine() -> None:
    def item(role: str, kind: str, text: str) -> str:
        return json.dumps(
            {"type": "message", "role": role, "content": [{"type": kind, "text": text}]}
        )

    text = "\n".join(
        [
            item("user", "input_text", "<environment_context>\n<cwd>/home/mnunez</cwd>"),
            item("user", "input_text", "<user_instructions>be brief</user_instructions>"),
            item("user", "input_text", "my name is Ana Ruiz"),
            item("assistant", "output_text", "hello Ana"),
        ]
    )
    assert conversation_paths(read_segments(text, "jsonl")) == {
        (3, "content", 0, "text"),
        (4, "content", 0, "text"),
    }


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
        B64_300,
        B64URL_300,
        B64_300.replace("+", "/"),
        "data:image/png;base64," + B64_300,
        "data:image/svg+xml;charset=utf-8;base64," + B64_300,
        "data:;base64," + B64URL_300,
    ],
)
def test_opaque_values(value: str) -> None:
    assert is_opaque(value)


@pytest.mark.parametrize(
    "value",
    [
        "A" * 199,
        "A" * 40,
        "A" * 200,
        "a-b_c/d+e=" * 25,
        B64_300.lower(),
        B64_300.upper(),
        "".join(c for c in B64_300 if not c.isdigit()),
        B64_300[:150] + "/" * 40 + B64_300[150:],
        "/home/mnunez/projectdir_subfolder_name/" * 6,
        "/home/mnunez/" + "Dir9/" * 50,
        B64_300[:150] + " " + B64_300[150:],
        "data:,hello",
        "data:text/plain;charset=utf-8,hola",
        "data:text/plain,mnunez@example.com",
        "data:text/plain;base64,aGVsbG8 gd29ybGQ=",
        "data:text/plain;base64,mnunez@example.com",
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
    yaml = cast(Format, "yaml")
    for fn in (lambda: read_segments("x", yaml), lambda: read_keys("x", yaml)):
        with pytest.raises(TranscriptFormatError, match="unknown format"):
            fn()
    with pytest.raises(TranscriptFormatError, match="unknown format"):
        write("x", yaml, [], {})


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
    start = time.thread_time()
    segs = read_segments(raw, "json")
    assert write(raw, "json", segs, {0: "x"}) == '["x"]'
    assert time.thread_time() - start < 2.0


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
    start = time.thread_time()
    assert detect_format(text) == "jsonl"
    segs = read_segments(text, "jsonl")
    keys = read_keys(text, "jsonl")
    targets = {s.index: s.text.replace("mnunez", "{{USER_1}}") for s in segs if "mnunez" in s.text}
    out = write(text, "jsonl", segs, targets)
    elapsed = time.thread_time() - start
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
    assert not formats._same_shape(formats.loads('{"a": 1}'), formats.loads('{"b": 1}'))
    assert not formats._same_shape(
        formats.loads('{"a": 1, "b": 2}'), formats.loads('{"b": 2, "a": 1}')
    )
    assert formats._same_shape(formats.loads('{"a": ["x"]}'), formats.loads('{"a": ["y"]}'))
    assert list(formats._tokenize(", 1")) == []


def test_type_and_role_are_structural_only_when_enum_like() -> None:
    text = json.dumps(
        {
            "type": "tool_use",
            "role": "user",
            "input": {"role": "Head of Payroll, Marta Núñez", "type": "x:y.z-w_1"},
            "meta": [{"type": "a" * 41}, {"type": "a" * 42}, {"role": "9lives"}, {"role": ""}],
        }
    )
    flags = [(s.key_path, s.structural) for s in read_segments(text, "json")]
    assert flags == [
        (("type",), True),
        (("role",), True),
        (("input", "role"), False),
        (("input", "type"), True),
        (("meta", 0, "type"), True),
        (("meta", 1, "type"), False),
        (("meta", 2, "role"), False),
        (("meta", 3, "role"), False),
    ]


def test_big_integers_are_segments() -> None:
    text = (
        '{"account": 12345678, "small": 12345, "neg": -1234567, "f": 1234567.0,'
        ' "e": 12345678e2, "list": [9876543210, true, null], "zero": 0}'
    )
    segs = read_segments(text, "json")
    assert [(s.key_path, s.text, s.opaque, s.structural) for s in segs] == [
        (("account",), "12345678", False, False),
        (("neg",), "-1234567", False, False),
        (("list", 0), "9876543210", False, False),
    ]
    assert all(type(s.text) is str for s in segs)
    assert write(text, "json", segs, {}) == text
    assert write(text, "json", segs, {0: "12345678"}) == text
    out = write(text, "json", segs, {0: "{{ES_DNI_1}}", 2: "é"})
    assert out == text.replace("12345678,", '"{{ES_DNI_1}}",').replace("9876543210", '"é"')
    assert read_keys(text, "json") == ["account", "small", "neg", "f", "e", "list", "zero"]


def test_big_integer_zones_and_top_level() -> None:
    text = json.dumps([{"role": "user", "content": 1234567}, {"role": "tool", "content": 7654321}])
    segs = read_segments(text, "json")
    assert [(s.key_path, s.zone) for s in segs if s.key_path[-1] == "content"] == [
        ((0, "content"), "conversation"),
        ((1, "content"), "machine"),
    ]
    assert read_segments("1234567", "json") == [Segment(0, "1234567", "machine", (), False, False)]
    assert read_segments("12345", "json") == []
    jl = '{"n": 1234567}\n1234567\n'
    jsegs = read_segments(jl, "jsonl")
    assert [s.key_path for s in jsegs] == [(1, "n"), (2,)]
    assert write(jl, "jsonl", jsegs, {0: "X", 1: "Y"}) == '{"n": "X"}\n"Y"\n'


def test_huge_integer_does_not_hit_conversion_limit() -> None:
    digits = "1" + "2" * 5000
    text = '{"n": ' + digits + "}"
    assert detect_format(text) == "json"
    segs = read_segments(text, "json")
    assert segs[0].text == digits
    assert write(text, "json", segs, {0: "N"}) == '{"n": "N"}'


def test_shape_check_allows_only_replaced_number_to_string() -> None:
    before = formats.loads('[1234567, {"a": 7654321}, 5, "s"]')
    loads = formats.loads
    assert formats._same_shape(before, loads('["a", {"a": 7654321}, 5, "s"]'), frozenset({0}))
    assert formats._same_shape(before, loads('[1234567, {"a": "b"}, 5, "s"]'), frozenset({1}))
    assert not formats._same_shape(before, loads('["a", {"a": 7654321}, 5, "s"]'), frozenset())
    assert not formats._same_shape(before, loads('["a", {"a": 7654321}, 5, "s"]'), frozenset({1}))
    assert not formats._same_shape(
        before, loads('[1234567, {"a": 7654321}, "5", "s"]'), frozenset({2})
    )
    assert not formats._same_shape(before, loads('[[1], {"a": 7654321}, 5, "s"]'), frozenset({0}))
    assert not formats._same_shape(before, loads('[1234567, {"a": 7654321}, 5, 6]'), frozenset({0}))


def test_number_splice_rejected_when_not_a_string(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(formats, "_encode", lambda value, ascii_only: "[1]")
    text = '{"n": 1234567}'
    with pytest.raises(TranscriptFormatError, match="structure"):
        write(text, "json", read_segments(text, "json"), {0: "x"})


@pytest.mark.parametrize(
    "tag",
    ["<bash-input>", "<bash-stdout>", "<bash-stderr>", "<task-notification>", "<system-reminder>"],
)
def test_claude_code_injected_tags_are_machine(tag: str) -> None:
    line = {"type": "user", "message": {"role": "user", "content": f"{tag}my name is X Y"}}
    blocks = {
        "type": "user",
        "message": {"role": "user", "content": [{"type": "text", "text": f"  {tag}x"}]},
    }
    text = json.dumps(line) + "\n" + json.dumps(blocks) + "\n"
    assert conversation_paths(read_segments(text, "jsonl")) == set()


def test_claude_code_assistant_text_with_tag_stays_conversation() -> None:
    line = {"type": "assistant", "message": {"role": "assistant", "content": "<bash-input>ok"}}
    assert conversation_paths(read_segments(json.dumps(line), "json")) == {("message", "content")}


def test_claude_code_sidechain_lines_are_machine() -> None:
    side = {
        "type": "user",
        "isSidechain": True,
        "message": {"role": "user", "content": "my name is Agent Prompt"},
    }
    main = dict(side, isSidechain=False)
    text = json.dumps(side) + "\n" + json.dumps(main) + "\n"
    assert conversation_paths(read_segments(text, "jsonl")) == {(2, "message", "content")}


def test_codex_injected_user_tags_are_machine() -> None:
    def item(role: str, kind: str, text: str) -> str:
        payload = {"type": "message", "role": role, "content": [{"type": kind, "text": text}]}
        return json.dumps({"type": "response_item", "payload": payload})

    text = "\n".join(
        [
            item("user", "input_text", "<environment_context>\n<cwd>/home/mnunez</cwd>"),
            item("user", "input_text", "<user_instructions>be brief</user_instructions>"),
            item("user", "input_text", "<permissions instructions>x"),
            item("user", "input_text", "my name is Marta"),
            item("assistant", "output_text", "<environment_context> quoted"),
        ]
    )
    assert conversation_paths(read_segments(text, "jsonl")) == {
        (4, "payload", "content", 0, "text"),
        (5, "payload", "content", 0, "text"),
    }


def test_generic_user_message_with_codex_tag_is_machine() -> None:
    text = json.dumps({"role": "user", "content": "<environment_context>x"})
    assert conversation_paths(read_segments(text, "json")) == set()


def test_chatgpt_user_editable_context_is_conversation() -> None:
    content = {
        "content_type": "user_editable_context",
        "user_profile": "I am Marta Núñez.",
        "user_instructions": "Call me Marta.",
        "other": "machine",
    }
    msg = {"author": {"role": "user"}, "content": content}
    bare = {"message": {"author": {"role": "user"}, "content": "not an object"}}
    text = json.dumps({"mapping": {"ctx": {"message": msg}, "x": {"message": None}, "y": bare}})
    base = ("mapping", "ctx", "message", "content")
    assert conversation_paths(read_segments(text, "json")) == {
        (*base, "user_profile"),
        (*base, "user_instructions"),
    }


@pytest.mark.parametrize(
    "doc",
    [
        {"properties": {"x": {"type": ["string", "null"]}}},
        {"role": ["user"], "content": "x"},
        {"type": {"a": 1}, "role": {"b": 2}},
        {"type": ["user"], "message": {"role": "user", "content": "x"}},
        {"type": "user", "message": {"content": [{"type": ["text"], "text": "x"}]}},
        {"type": "response_item", "payload": {"role": ["user"], "content": []}},
        {"type": "response_item", "payload": {"role": "user", "content": [{"type": [1]}]}},
        {
            "mapping": {
                "a": {"message": {"author": {"role": ["user"]}, "content": {"parts": ["x"]}}}
            }
        },
        {"chat_messages": [{"content": [{"type": ["text"], "text": "x"}]}]},
        {"content": [{"type": [["tool_use"]], "input": {"role": "user", "content": "x"}}]},
    ],
)
def test_non_string_type_and_role_do_not_crash(doc: object) -> None:
    text = json.dumps(doc)
    segs = read_segments(text, "json")
    assert write(text, "json", segs, {}) == text
    two = text + "\n" + text
    assert write(two, "jsonl", read_segments(two, "jsonl"), {}) == two


_FUZZ_KEYS = [
    "type", "role", "content", "message", "text", "payload", "mapping", "chat_messages",
    "parts", "author", "isMeta", "isSidechain", "content_type", "user_profile",
    "about_user_message", "input", "data",
]  # fmt: skip
_FUZZ_STRS = [
    "user", "assistant", "human", "text", "tool_use", "tool_result", "response_item",
    "input_text", "output_text", "user_editable_context", "<system-reminder>x",
    "<environment_context>", "Marta Núñez", "mnunez", "", "data:;base64,", B64_300,
    "3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f", 'q"uo\\te', "é 𝄞",
]  # fmt: skip


def _fuzz_value(rng: random.Random, depth: int) -> object:
    r = rng.random()
    if depth > 5 or r < 0.35:
        return rng.choice(
            [
                rng.choice(_FUZZ_STRS),
                rng.randint(-(10**9), 10**9),
                rng.random() * 1e7,
                True,
                False,
                None,
            ]
        )
    if r < 0.6:
        return [_fuzz_value(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    return {rng.choice(_FUZZ_KEYS): _fuzz_value(rng, depth + 1) for _ in range(rng.randint(0, 5))}


def _fuzz_doc(rng: random.Random) -> object:
    v = lambda: _fuzz_value(rng, 2)  # noqa: E731
    shapes = [
        lambda: {"type": v(), "isSidechain": v(), "message": {"role": v(), "content": v()}},
        lambda: {"type": "user", "message": {"content": [{"type": v(), "text": v()}, v()]}},
        lambda: {"type": "response_item", "payload": {"role": v(), "content": [v(), v()]}},
        lambda: {"mapping": {"n": {"message": {"author": {"role": v()}, "content": v()}}}},
        lambda: {"chat_messages": [{"text": v(), "content": [v(), {"type": v()}]}, v()]},
        lambda: [{"role": v(), "content": v()}, {"type": v(), "input": v()}],
        lambda: _fuzz_value(rng, 0),
    ]
    return rng.choice(shapes)()


def test_random_json_never_crashes_and_round_trips() -> None:
    rng = random.Random(20261209)
    for _ in range(400):
        doc = _fuzz_doc(rng)
        text = json.dumps(doc, ensure_ascii=rng.random() < 0.5, indent=rng.choice([None, 1]))
        fmt: Format = "json"
        if rng.random() < 0.3:
            text = "\n".join(json.dumps(_fuzz_doc(rng)) for _ in range(rng.randint(1, 4)))
            fmt = "jsonl"
        detect_format(text)
        segs = read_segments(text, fmt)
        assert write(text, fmt, segs, {}) == text
        new = {s.index: s.text + "~" for s in segs if rng.random() < 0.5}
        out = write(text, fmt, segs, new)
        after = read_segments(out, fmt)
        assert [s.key_path for s in after] == [s.key_path for s in segs]
        assert [s.text for s in after] == [new.get(s.index, s.text) for s in segs]
        cut = text[: rng.randint(0, len(text))]
        with contextlib.suppress(TranscriptFormatError):
            write(cut, fmt, read_segments(cut, fmt), {})


@pytest.mark.parametrize(
    "value",
    [
        "data:image/png;name=cv.png;base64,iVBORw0KGgo=",
        "data:application/pdf;filename=Marta_Nunez_CV.pdf;base64,JVBERi0=",
        "data:text/plain;charset=utf-8;name=x;base64,aGVsbG8=",
        "data:9x/y;base64,aGVsbG8=",
        "data:text/plain;charset=;base64,aGVsbG8=",
    ],
)
def test_data_uri_with_other_parameters_is_not_opaque(value: str) -> None:
    assert not is_opaque(value)


@pytest.mark.parametrize(
    "value",
    [
        "data:text/plain;charset=utf-8;base64," + B64_300,
        "data:text/plain;CHARSET=UTF-8;base64," + B64_300,
        "data:application/vnd.ms-excel;base64," + B64_300,
    ],
)
def test_data_uri_with_charset_only_is_opaque(value: str) -> None:
    assert is_opaque(value)


def test_structural_segments_accept_replacements() -> None:
    text = '{"role": "mnunez", "type": "user", "n": [{"role": "assistant"}]}'
    segs = read_segments(text, "json")
    assert [(s.text, s.structural) for s in segs] == [
        ("mnunez", True),
        ("user", True),
        ("assistant", True),
    ]
    out = write(text, "json", segs, {0: "{{USER_1}}"})
    assert out == '{"role": "{{USER_1}}", "type": "user", "n": [{"role": "assistant"}]}'
    jl = text + "\n"
    jsegs = read_segments(jl, "jsonl")
    assert write(jl, "jsonl", jsegs, {0: "{{USER_1}}"}) == out + "\n"


def test_integer_digit_threshold() -> None:
    text = "[-12345, 123456, -123456, -0, 0, 12345, 1234567890123]"
    segs = read_segments(text, "json")
    assert [(s.key_path, s.text) for s in segs] == [
        ((1,), "123456"),
        ((2,), "-123456"),
        ((6,), "1234567890123"),
    ]
    assert write(text, "json", segs, {1: "N"}) == text.replace("-123456,", '"N",')


def test_detect_scalars_arrays_and_empty() -> None:
    for scalar in ("42", "-1234567", "true", "null", '"s"', "  3.5\n"):
        assert detect_format(scalar) == "text"
        assert detect_format(scalar, "a.jsonl") == "text"
    assert detect_format("[1, 2]") == "json"
    assert detect_format('[\n  {"role": "user", "content": "hi"}\n]\n') == "json"
    assert detect_format('[{"a": 1}]', "a.jsonl") == "json"
    assert detect_format('{"a": 1}', "a.jsonl") == "jsonl"
    assert detect_format("") == "text"
    assert detect_format("\ufeff") == "text"
    assert detect_format("", "a.jsonl") == "jsonl"
    assert read_segments("", "text") == []
    assert read_segments("", "jsonl") == []
    with pytest.raises(TranscriptFormatError, match="line 1, column 1"):
        read_segments("", "json")


@pytest.mark.parametrize(
    "text",
    [
        '{"a":1}\r{"b":2}\n{"c":"x"}\n',
        '{"a": "x"}\r\n{"b": "y"}\r\n{"trunc\r\r\n',
        'not json\rmore\n{"a":"b"}\n',
    ],
)
def test_raw_jsonl_line_with_bare_cr_round_trips(text: str) -> None:
    fmt = detect_format(text, "f.jsonl")
    assert fmt == "jsonl"
    segs = read_segments(text, fmt)
    assert write(text, fmt, segs, {}) == text


def test_raw_jsonl_line_with_bare_cr_can_be_redacted() -> None:
    text = 'mail ana.ruiz@example.com\rok\n{"a":"b"}\n'
    segs = read_segments(text, "jsonl")
    raw = next(i for i, s in enumerate(segs) if "\r" in s.text)
    new = segs[raw].text.replace("ana.ruiz@example.com", "{{EMAIL}}")
    out = write(text, "jsonl", segs, {raw: new})
    assert out == 'mail {{EMAIL}}\rok\n{"a":"b"}\n'
    with pytest.raises(TranscriptFormatError):
        write(text, "jsonl", segs, {raw: new.replace("\r", "")})


def test_short_data_uri_payload_is_scanned() -> None:
    assert not is_opaque("data:;base64,4111111111111111")
    assert is_opaque("data:image/png;base64," + B64_300)


@pytest.mark.parametrize(
    "value", ["data:image/png;base64,iVBORw0KGgo=", "data:;base64,", "data:;base64,aGVsbG8="]
)
def test_data_uri_with_short_payload_is_scanned(value: str) -> None:
    assert not is_opaque(value)
