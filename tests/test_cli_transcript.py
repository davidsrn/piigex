from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from piigex.cli import main
from piigex.transcript import capture, redactor
from piigex.transcript.capture import SelfIdentity

# All names, accounts, hosts and identifiers below are fictional.

FIXTURES = Path(__file__).parent / "fixtures" / "transcripts"
IBAN = "GB29NWBK60161331926819"
ANTHROPIC = "sk-ant-api03-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8_-Qr9"
CHAT = "Marta: hola\nAna: hi Marta, IBAN " + IBAN + "\nMarta: my name is Marta Núñez\nAna: ok\n"


class Run:
    def __init__(self, code: int, out: bytes, err: str) -> None:
        self.code = code
        self.out = out
        self.err = err

    @property
    def text(self) -> str:
        return self.out.decode("utf-8")


@pytest.fixture(autouse=True)
def no_real_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom() -> SelfIdentity:
        raise AssertionError("tests must never read the real identity")

    monkeypatch.setattr(capture, "read_self_identity", boom)


@pytest.fixture()
def cli(monkeypatch: pytest.MonkeyPatch) -> Any:
    def run(args: list[str], stdin: bytes = b"") -> Run:
        out = io.BytesIO()
        stdout = io.TextIOWrapper(out, encoding="utf-8")
        err = io.StringIO()
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin), encoding="utf-8"))
        monkeypatch.setattr(sys, "stdout", stdout)
        monkeypatch.setattr(sys, "stderr", err)
        code = 0
        try:
            main(args)
        except SystemExit as exc:
            code = int(exc.code or 0)
        stdout.flush()
        return Run(code, out.getvalue(), err.getvalue())

    return run


def write(path: Path, text: str) -> Path:
    path.write_bytes(text.encode("utf-8"))
    return path


# --- transcript ----------------------------------------------------------------------------


def test_transcript_file_to_stdout_with_no_map_notice(cli: Any, tmp_path: Path) -> None:
    src = write(tmp_path / "chat.md", CHAT)
    r = cli(["transcript", str(src)])
    assert r.code == 0
    assert r.text == (
        "{{PERSON_1}}: hola\n{{PERSON_2}}: hi {{PERSON_1}}, IBAN {{IBAN_1}}\n"
        "{{PERSON_1}}: my name is {{PERSON_1}}\n{{PERSON_2}}: ok\n"
    )
    assert "no map written" in r.err
    assert "cannot be restored" in r.err
    assert sorted(p.name for p in tmp_path.iterdir()) == ["chat.md"]


def test_transcript_output_and_map_files_then_restore(cli: Any, tmp_path: Path) -> None:
    src = write(tmp_path / "chat.md", CHAT)
    out = tmp_path / "out.md"
    mp = tmp_path / "map.json"
    r = cli(["transcript", str(src), "-o", str(out), "--map", str(mp)])
    assert r.code == 0
    assert r.out == b""
    assert "no map written" not in r.err
    redacted = out.read_text(encoding="utf-8")
    assert "Marta" not in redacted and IBAN not in redacted
    raw_map = mp.read_bytes().decode("utf-8")
    assert raw_map.endswith("}\n")
    m = json.loads(raw_map)
    assert m["piigex_map"] == 1
    assert m["tokens"]["{{PERSON_1}}"]["value"] == "Marta Núñez"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["chat.md", "map.json", "out.md"]

    reply = write(tmp_path / "reply.txt", "Thanks {{PERSON_1}}, {{IBAN_1}} is ok. {{PERSON_7}}")
    back = tmp_path / "back.txt"
    r = cli(["restore", str(reply), "--map", str(mp), "-o", str(back)])
    assert r.code == 0
    assert back.read_text(encoding="utf-8") == f"Thanks Marta Núñez, {IBAN} is ok. {{{{PERSON_7}}}}"
    assert "1 token(s) are not in the map" in r.err


def test_restore_round_trip_to_stdout(cli: Any, tmp_path: Path) -> None:
    text = f"IBAN {IBAN} and key {ANTHROPIC} in /home/mnunez/x\n"
    src = write(tmp_path / "in.txt", text)
    out = tmp_path / "out.txt"
    mp = tmp_path / "m.json"
    assert cli(["transcript", str(src), "-o", str(out), "--map", str(mp)]).code == 0
    r = cli(["restore", str(out), "--map", str(mp)])
    assert r.code == 0
    assert r.text == text
    assert r.err == ""


def test_transcript_stdin_to_stdout(cli: Any) -> None:
    line = json.dumps(
        {"type": "user", "message": {"role": "user", "content": "my name is Jo Park"}}
    )
    r = cli(["transcript", "-", "--format", "jsonl"], (line + "\n").encode())
    assert r.code == 0
    assert json.loads(r.text)["message"]["content"] == "my name is {{PERSON_1}}"
    r = cli(["transcript", "-", "-o", "-"], b"my name is Jo Park")
    assert r.text == "my name is {{PERSON_1}}"


def test_restore_from_stdin(cli: Any, tmp_path: Path) -> None:
    mp = tmp_path / "m.json"
    mp.write_text(
        json.dumps({"piigex_map": 1, "tokens": {"{{PERSON_1}}": {"value": "Jo Park"}}}),
        encoding="utf-8",
    )
    r = cli(["restore", "-", "--map", str(mp)], b"hi {{PERSON_1}}")
    assert (r.code, r.text) == (0, "hi Jo Park")


def test_bom_and_crlf_preserved_through_cli(cli: Any, tmp_path: Path) -> None:
    src = tmp_path / "s.jsonl"
    lines = [
        json.dumps({"type": "user", "message": {"role": "user", "content": "my name is Ana Ruiz"}}),
        json.dumps({"cwd": "C:\\Users\\mnunez\\x"}),
    ]
    src.write_bytes(b"\xef\xbb\xbf" + "\r\n".join(lines).encode() + b"\r\n")
    out = tmp_path / "o.jsonl"
    assert cli(["transcript", str(src), "-o", str(out)]).code == 0
    data = out.read_bytes()
    assert data.startswith(b"\xef\xbb\xbf")
    assert data.count(b"\r\n") == 2
    assert b"Ana" not in data and b"mnunez" not in data


def test_utf16_input_written_back_as_utf16(cli: Any, tmp_path: Path) -> None:
    src = tmp_path / "ps.txt"
    src.write_bytes(b"\xff\xfe" + "my name is Ana Ruiz\r\n".encode("utf-16-le"))
    out = tmp_path / "o.txt"
    assert cli(["transcript", str(src), "-o", str(out)]).code == 0
    assert out.read_bytes() == b"\xff\xfe" + "my name is {{PERSON_1}}\r\n".encode("utf-16-le")


def test_report_to_stderr_has_counts_not_values(cli: Any, tmp_path: Path) -> None:
    src = write(tmp_path / "chat.md", CHAT)
    r = cli(["transcript", str(src), "--report"])
    assert r.code == 0
    start = r.err.index("{")
    end = r.err.rindex("}") + 1
    report = json.loads(r.err[start:end])
    assert report["tokens"] == {"IBAN": 1, "PERSON": 2}
    assert report["audit"]["failures"] == 0
    assert report["encoding"] == "utf-8"
    assert "Marta" not in r.err and IBAN not in r.err


def test_warnings_summary_without_report(cli: Any, tmp_path: Path) -> None:
    src = write(tmp_path / "k.json", json.dumps({"Marta Núñez": "my name is Marta Núñez"}))
    r = cli(["transcript", str(src), "--name", "Marta Núñez"])
    assert r.code == 0
    assert "audit: 1 warning(s)" in r.err


def test_name_self_and_remotes_flags(
    cli: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        capture,
        "read_self_identity",
        lambda: SelfIdentity("Jo Park", "jpark", "workbox", ()),
    )
    text = "Ana Ruiz and Jo met on workbox. https://github.com/teamowner/repo\n"
    src = write(tmp_path / "t.txt", text)
    r = cli(["transcript", str(src), "--name", "Ana Ruiz", "--self", "--redact-remotes"])
    assert r.code == 0
    assert r.text == (
        "{{PERSON_1}} and {{PERSON_2}} met on {{HOST_1}}. https://github.com/{{USER_1}}/repo\n"
    )


def test_secrets_default_and_no_secrets(cli: Any, tmp_path: Path) -> None:
    src = write(tmp_path / "s.txt", f"key {ANTHROPIC} password=hunter22")
    assert cli(["transcript", str(src)]).text == (
        "key {{SECRETS_ANTHROPIC_KEY_1}} password={{SECRETS_ASSIGNMENT_1}}"
    )
    assert cli(["transcript", str(src), "--no-secrets"]).text == (
        f"key {ANTHROPIC} password=hunter22"
    )
    keyed = write(tmp_path / "k.json", '{"input": {"password": "hunter22"}}')
    assert json.loads(cli(["transcript", str(keyed)]).text) == {
        "input": {"password": "{{SECRETS_ASSIGNMENT_1}}"}
    }


def test_selection_flags(cli: Any, tmp_path: Path) -> None:
    src = write(tmp_path / "s.txt", f"IBAN {IBAN} DNI 12345678Z NPI 1234567893")
    r = cli(["transcript", str(src), "--detectors", "es_dni", "--no-secrets"])
    assert r.text == f"IBAN {IBAN} DNI {{{{ES_DNI_1}}}} NPI 1234567893"
    r = cli(["transcript", str(src), "--regions", "es", "--exclude", "es_dni"])
    assert r.text == f"IBAN {IBAN} DNI 12345678Z NPI 1234567893"
    r = cli(["transcript", str(src), "--prefer", "us"])
    assert "{{US_NPI_1}}" in r.text


def _break_redaction(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(redactor, "_redact_segment", lambda seg, *args: seg.text)


def test_strict_audit_failure_exits_1_and_writes_nothing(
    cli: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = write(tmp_path / "chat.md", CHAT)
    out = tmp_path / "out.md"
    out.write_text("previous content", encoding="utf-8")
    mp = tmp_path / "map.json"
    _break_redaction(monkeypatch)
    r = cli(["transcript", str(src), "-o", str(out), "--map", str(mp), "--report"])
    assert r.code == 1
    assert "nothing written" in r.err
    assert out.read_text(encoding="utf-8") == "previous content"
    assert not mp.exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["chat.md", "out.md"]
    assert '"failures": ' in r.err
    assert "Marta" not in r.err
    r = cli(["transcript", str(src)])
    assert (r.code, r.out) == (1, b"")


def test_no_strict_writes_and_warns(
    cli: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = write(tmp_path / "chat.md", CHAT)
    out = tmp_path / "out.md"
    _break_redaction(monkeypatch)
    r = cli(["transcript", str(src), "-o", str(out), "--no-strict"])
    assert r.code == 0
    assert out.read_text(encoding="utf-8") == CHAT
    assert "the leak audit found" in r.err


@pytest.mark.parametrize(
    "args",
    [
        ["IN", "-o", "IN"],
        ["IN", "-o", "SUB/../IN"],
        ["IN", "--map", "IN"],
        ["IN", "-o", "OUT", "--map", "OUT"],
        ["IN", "-o", "OUT", "--map", "./OUT"],
        ["IN", "--map", "-"],
    ],
)
def test_transcript_refusals(cli: Any, tmp_path: Path, args: list[str]) -> None:
    src = write(tmp_path / "in.md", CHAT)
    (tmp_path / "sub").mkdir()
    names = {"IN": str(src), "OUT": str(tmp_path / "out.md")}

    def expand(a: str) -> str:
        if a.startswith("SUB/"):
            return str(tmp_path / "sub" / ".." / "in.md")
        if a == "./OUT":
            return str(tmp_path / "." / "out.md")
        return names.get(a, a)

    r = cli(["transcript", *[expand(a) for a in args]])
    assert r.code == 2
    assert r.out == b""
    assert src.read_text(encoding="utf-8") == CHAT
    assert sorted(p.name for p in tmp_path.iterdir()) == ["in.md", "sub"]


@pytest.mark.parametrize("target", ["IN", "MAP"])
def test_restore_refusals(cli: Any, tmp_path: Path, target: str) -> None:
    src = write(tmp_path / "in.txt", "{{PERSON_1}}")
    mp = write(tmp_path / "m.json", json.dumps({"piigex_map": 1, "tokens": {}}))
    out = src if target == "IN" else mp
    r = cli(["restore", str(src), "--map", str(mp), "-o", str(out)])
    assert r.code == 2
    assert src.read_text(encoding="utf-8") == "{{PERSON_1}}"
    assert json.loads(mp.read_text(encoding="utf-8"))["piigex_map"] == 1


def test_restore_map_dash_refused(cli: Any, tmp_path: Path) -> None:
    src = write(tmp_path / "in.txt", "x")
    assert cli(["restore", str(src), "--map", "-"]).code == 2


def test_restore_bad_maps(cli: Any, tmp_path: Path) -> None:
    src = write(tmp_path / "in.txt", "x")
    missing = cli(["restore", str(src), "--map", str(tmp_path / "nope.json")])
    assert missing.code == 2 and "cannot read" in missing.err
    bad = write(tmp_path / "bad.json", "{not json")
    r = cli(["restore", str(src), "--map", str(bad)])
    assert r.code == 2 and "not valid JSON" in r.err
    wrong = write(tmp_path / "wrong.json", "{}")
    r = cli(["restore", str(src), "--map", str(wrong)])
    assert r.code == 2 and "not a piigex map" in r.err


def test_input_errors(cli: Any, tmp_path: Path) -> None:
    r = cli(["transcript", str(tmp_path / "missing.txt")])
    assert r.code == 2 and "cannot read" in r.err
    bad = write(tmp_path / "bad.json", '{"a": ')
    out = tmp_path / "o.json"
    r = cli(["transcript", str(bad), "--format", "json", "-o", str(out)])
    assert r.code == 2
    assert "line 1, column" in r.err and "nothing written" in r.err
    assert not out.exists()


def test_write_error_exit_2(cli: Any, tmp_path: Path) -> None:
    src = write(tmp_path / "in.txt", "hello")
    r = cli(["transcript", str(src), "-o", str(tmp_path / "no" / "dir" / "o.txt")])
    assert r.code == 2 and "cannot write" in r.err
    mp = write(tmp_path / "m.json", json.dumps({"piigex_map": 1, "tokens": {}}))
    r = cli(["restore", str(src), "--map", str(mp), "-o", str(tmp_path / "no" / "o.txt")])
    assert r.code == 2 and "cannot write" in r.err


def test_fixture_through_cli(cli: Any, tmp_path: Path) -> None:
    out = tmp_path / "o.jsonl"
    mp = tmp_path / "m.json"
    src = FIXTURES / "claude_code_session.jsonl"
    r = cli(["transcript", str(src), "-o", str(out), "--map", str(mp)])
    assert r.code == 0
    data = out.read_text(encoding="utf-8")
    for raw in ("Marta", "Núñez", "mnunez"):
        assert raw not in data
    back = cli(["restore", str(out), "--map", str(mp)])
    assert "Marta Núñez" in back.text


def test_text_stdout_fallback_without_buffer(monkeypatch: pytest.MonkeyPatch) -> None:
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdin", io.StringIO("my name is Jo Park"))
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", io.StringIO())
    main(["transcript", "-"])
    assert out.getvalue() == "my name is {{PERSON_1}}"


def test_module_entry_point() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "piigex.cli", "transcript", "-"],
        input=b"my name is Jo Park, IBAN " + IBAN.encode(),
        capture_output=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0
    assert proc.stdout == b"my name is {{PERSON_1}}, IBAN {{IBAN_1}}"


def test_atomic_write_failure_leaves_no_temp_file(
    cli: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = write(tmp_path / "in.txt", "my name is Jo Park")
    out = write(tmp_path / "out.txt", "previous content")

    def fail(a: Any, b: Any) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr("piigex.cli.os.replace", fail)
    r = cli(["transcript", str(src), "-o", str(out)])
    assert r.code == 2
    assert "No space left" in r.err
    assert out.read_text(encoding="utf-8") == "previous content"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["in.txt", "out.txt"]


def test_mixed_encoding_round_trips_bytes_and_prints_note(cli: Any, tmp_path: Path) -> None:
    src = tmp_path / "mixed.txt"
    src.write_bytes("Núñez approved it. Marta too.".encode() + b"\xe9\n")
    out = tmp_path / "o.txt"
    mp = tmp_path / "m.json"
    r = cli(["transcript", str(src), "--name", "Marta Núñez", "-o", str(out), "--map", str(mp)])
    assert r.code == 0
    assert out.read_bytes() == b"{{PERSON_1}} approved it. {{PERSON_1}} too.\xe9\n"
    assert "note: 1 byte(s) are not valid UTF-8" in r.err
    back = tmp_path / "b.txt"
    assert cli(["restore", str(out), "--map", str(mp), "-o", str(back)]).code == 0
    assert json.loads(mp.read_text(encoding="utf-8"))["source_encoding"] == (
        "utf-8+surrogateescape"
    )
    assert back.read_bytes() == "Marta Núñez approved it. Marta Núñez too.".encode() + b"\xe9\n"


def test_notes_printed_without_report(cli: Any, tmp_path: Path) -> None:
    src = write(tmp_path / "t.txt", "see ~/.claude/projects/C--Users-zzq-repo")
    r = cli(["transcript", str(src)])
    assert r.code == 0
    assert "note: encoded-only account, not registered" in r.err


@pytest.mark.parametrize(
    "data",
    [
        f"IBAN {IBAN}\n".encode("utf-16-le"),
        b"\xff\xfe" + b"a\x00b",
        b"\xff\xfe\x00\x00" + b"a\x00\x00",
    ],
)
def test_undecodable_input_exit_2_nothing_written(cli: Any, tmp_path: Path, data: bytes) -> None:
    src = tmp_path / "in.txt"
    src.write_bytes(data)
    out = tmp_path / "o.txt"
    r = cli(["transcript", str(src), "-o", str(out), "--map", str(tmp_path / "m.json")])
    assert r.code == 2
    assert "nothing written" in r.err
    assert sorted(p.name for p in tmp_path.iterdir()) == ["in.txt"]


def test_restore_non_utf8_reply_with_non_latin1_value(cli: Any, tmp_path: Path) -> None:
    reply = tmp_path / "reply.txt"
    reply.write_bytes(b"caf\xe9 {{PERSON_1}}")
    mp = tmp_path / "m.json"
    mp.write_text(
        json.dumps({"piigex_map": 1, "tokens": {"{{PERSON_1}}": {"value": "Ana Ruiz\u2013Gil"}}}),
        encoding="utf-8",
    )
    r = cli(["restore", str(reply), "--map", str(mp)])
    assert r.code == 0
    assert r.out == b"caf\xe9 Ana Ruiz\x96Gil"


def test_restore_unencodable_value_exit_2(cli: Any, tmp_path: Path) -> None:
    reply = tmp_path / "reply.txt"
    reply.write_bytes(b"\xff\xfe" + "hi {{PERSON_1}}".encode("utf-16-le"))
    mp = write(
        tmp_path / "m.json", '{"piigex_map": 1, "tokens": {"{{PERSON_1}}": {"value": "\\ud800"}}}'
    )
    out = tmp_path / "o.txt"
    r = cli(["restore", str(reply), "--map", str(mp), "-o", str(out)])
    assert r.code == 2
    assert "cannot be written" in r.err
    assert not out.exists()


def test_restore_undecodable_input_exit_2(cli: Any, tmp_path: Path) -> None:
    reply = tmp_path / "reply.txt"
    reply.write_bytes(b"\xff\xfe" + b"a\x00b")
    mp = write(tmp_path / "m.json", json.dumps({"piigex_map": 1, "tokens": {}}))
    r = cli(["restore", str(reply), "--map", str(mp)])
    assert r.code == 2 and "multiple of 2" in r.err


def test_map_with_utf8_bom_is_accepted(cli: Any, tmp_path: Path) -> None:
    mp = tmp_path / "m.json"
    body = json.dumps({"piigex_map": 1, "tokens": {"{{PERSON_1}}": {"value": "Jo Park"}}})
    mp.write_bytes(b"\xef\xbb\xbf" + body.encode())
    r = cli(["restore", "-", "--map", str(mp)], b"hi {{PERSON_1}}")
    assert (r.code, r.text) == (0, "hi Jo Park")


def test_cp1252_file_round_trip_through_cli(cli: Any, tmp_path: Path) -> None:
    original = b"my name is Marta N\xfa\xf1ez, IBAN " + IBAN.encode() + b"\r\n"
    src = tmp_path / "legacy.txt"
    src.write_bytes(original)
    out = tmp_path / "o.txt"
    mp = tmp_path / "m.json"
    r = cli(["transcript", str(src), "-o", str(out), "--map", str(mp)])
    assert r.code == 0
    assert "note: input read as Windows-1252" in r.err
    assert out.read_bytes() == b"my name is {{PERSON_1}}, IBAN {{IBAN_1}}\r\n"
    back = cli(["restore", str(out), "--map", str(mp)])
    assert back.code == 0
    assert back.out == original
    assert json.loads(mp.read_text(encoding="utf-8"))["source_encoding"] == "cp1252"
    assert back.err == ""


def test_restore_cp1252_reply_falls_back_to_utf8(cli: Any, tmp_path: Path) -> None:
    reply = tmp_path / "reply.txt"
    reply.write_bytes(b"caf\xe9 {{PERSON_1}}")
    mp = tmp_path / "m.json"
    mp.write_text(
        json.dumps({"piigex_map": 1, "tokens": {"{{PERSON_1}}": {"value": "\u0141ukasz"}}}),
        encoding="utf-8",
    )
    r = cli(["restore", str(reply), "--map", str(mp)])
    assert r.code == 0
    assert r.out == "caf\xe9 \u0141ukasz".encode()
    assert "written as UTF-8" in r.err


def _round_trip(cli: Any, tmp_path: Path, original: bytes, *extra: str) -> tuple[bytes, Any]:
    src = tmp_path / "in.txt"
    src.write_bytes(original)
    out = tmp_path / "o.txt"
    mp = tmp_path / "m.json"
    assert cli(["transcript", str(src), "-o", str(out), "--map", str(mp), *extra]).code == 0
    back = tmp_path / "b.txt"
    r = cli(["restore", str(out), "--map", str(mp), "-o", str(back)])
    assert r.code == 0
    return back.read_bytes(), json.loads(mp.read_text(encoding="utf-8"))


def test_mixed_file_names_only_multibyte_restores_byte_identical(cli: Any, tmp_path: Path) -> None:
    original = "my name is Marta Núñez, see you.".encode() + b"\xff\n"
    back, m = _round_trip(cli, tmp_path, original)
    assert (tmp_path / "o.txt").read_bytes() == b"my name is {{PERSON_1}}, see you.\xff\n"
    assert m["source_encoding"] == "utf-8+surrogateescape"
    assert back == original


def test_cp1252_file_restores_byte_identical(cli: Any, tmp_path: Path) -> None:
    original = b"my name is Marta N\xfa\xf1ez, IBAN " + IBAN.encode() + b" \x80\n"
    back, m = _round_trip(cli, tmp_path, original)
    assert m["source_encoding"] == "cp1252"
    assert back == original


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"])
def test_bom_encodings_restore_byte_identical(cli: Any, tmp_path: Path, encoding: str) -> None:
    original = ("\ufeffmy name is Marta Núñez, IBAN " + IBAN + "\r\n").encode(encoding)
    back, m = _round_trip(cli, tmp_path, original)
    assert m["source_encoding"] == encoding
    assert back == original


def test_plain_utf8_map_has_no_source_encoding(cli: Any, tmp_path: Path) -> None:
    original = "my name is Marta Núñez\n".encode()
    back, m = _round_trip(cli, tmp_path, original)
    assert "source_encoding" not in m
    assert back == original


def _cp1252_map(tmp_path: Path) -> Path:
    mp = tmp_path / "m.json"
    mp.write_text(
        json.dumps(
            {
                "piigex_map": 1,
                "source_encoding": "cp1252",
                "tokens": {"{{PERSON_1}}": {"value": "Marta Núñez"}},
            }
        ),
        encoding="utf-8",
    )
    return mp


def test_utf8_reply_with_cp1252_map_falls_back_with_note(cli: Any, tmp_path: Path) -> None:
    reply = tmp_path / "reply.txt"
    reply.write_bytes("Gracias {{PERSON_1}}, ¿qué tal?".encode())
    r = cli(["restore", str(reply), "--map", str(_cp1252_map(tmp_path))])
    assert r.code == 0
    assert r.out == "Gracias Marta Núñez, ¿qué tal?".encode()
    assert "not cp1252 like the redacted file" in r.err


def test_ascii_reply_with_cp1252_map_uses_cp1252(cli: Any, tmp_path: Path) -> None:
    r = cli(["restore", "-", "--map", str(_cp1252_map(tmp_path))], b"hi {{PERSON_1}}")
    assert (r.code, r.out, r.err) == (0, b"hi Marta N\xfa\xf1ez", "")


@pytest.mark.parametrize(
    ("source", "reply"),
    [
        ("utf-16-le", b"hi {{PERSON_1}}"),
        ("utf-16-be", b"\xff\xfe" + "hi {{PERSON_1}}".encode("utf-16-le")),
        ("utf-8+surrogateescape", b"\xff\xfe" + "hi {{PERSON_1}}".encode("utf-16-le")),
        ("cp1252", b"hi \x81 {{PERSON_1}}"),
    ],
)
def test_reply_in_other_encoding_falls_back(
    cli: Any, tmp_path: Path, source: str, reply: bytes
) -> None:
    mp = tmp_path / "m.json"
    body = {"piigex_map": 1, "source_encoding": source, "tokens": {"{{PERSON_1}}": {"value": "Jo"}}}
    mp.write_text(json.dumps(body), encoding="utf-8")
    src = tmp_path / "reply.txt"
    src.write_bytes(reply)
    r = cli(["restore", str(src), "--map", str(mp)])
    assert f"not {source} like the redacted file" in r.err


# --- legacy and mixed encodings, write order (review round 2) -------------------------------


@pytest.mark.parametrize(
    "sample",
    [
        "User: Je suis Marta Núñez. CAFÉ\u00a0: oui\n",
        "User: Je suis Marta Núñez.\nSubject: “NOTE FOR JOSÉ”\n",
    ],
)
@pytest.mark.parametrize("names", [[], ["--name", "Marta Núñez"]])
def test_cp1252_samples_through_cli(
    cli: Any, tmp_path: Path, sample: str, names: list[str]
) -> None:
    original = sample.encode("cp1252")
    back, m = _round_trip(cli, tmp_path, original, *names)
    redacted = (tmp_path / "o.txt").read_bytes()
    assert b"Marta" not in redacted and b"N\xfa\xf1ez" not in redacted
    assert m["source_encoding"] == "cp1252"
    assert back == original


@pytest.mark.parametrize("names", [[], ["--name", "Marta Núñez"]])
def test_mixed_file_name_in_cp1252_bytes_strict_fails(
    cli: Any, tmp_path: Path, names: list[str]
) -> None:
    src = tmp_path / "in.txt"
    src.write_bytes("café über naïve: ".encode() + b"Je suis Marta N\xfa\xf1ez.\n")
    out = tmp_path / "o.txt"
    r = cli(["transcript", str(src), "-o", str(out), "--map", str(tmp_path / "m.json"), *names])
    assert r.code == 1
    assert "convert the file to UTF-8" in r.err
    assert "nothing written" in r.err
    assert sorted(p.name for p in tmp_path.iterdir()) == ["in.txt"]
    r = cli(["transcript", str(src), "-o", str(out), "--no-strict", *names])
    assert r.code == 0
    assert "the leak audit found" in r.err
    assert out.exists()


def test_mixed_file_harmless_stray_bytes_through_cli(cli: Any, tmp_path: Path) -> None:
    original = "café über naïve: my name is Marta Núñez, ".encode() + b"\xff\n"
    back, m = _round_trip(cli, tmp_path, original)
    assert m["source_encoding"] == "utf-8+surrogateescape"
    assert back == original


def test_report_encoding_matches_map(cli: Any, tmp_path: Path) -> None:
    src = tmp_path / "in.txt"
    src.write_bytes("café über naïve ".encode() + b"\xff\n")
    mp = tmp_path / "m.json"
    r = cli(["transcript", str(src), "--map", str(mp), "--report"])
    report = json.loads(r.err[r.err.index("{") : r.err.rindex("}") + 1])
    assert report["encoding"] == json.loads(mp.read_text(encoding="utf-8"))["source_encoding"]


def test_map_write_failure_leaves_no_output(cli: Any, tmp_path: Path) -> None:
    src = write(tmp_path / "in.txt", "my name is Jo Park")
    out = tmp_path / "o.txt"
    r = cli(["transcript", str(src), "-o", str(out), "--map", str(tmp_path / "no" / "m.json")])
    assert r.code == 2 and "nothing written" in r.err
    assert sorted(p.name for p in tmp_path.iterdir()) == ["in.txt"]


def test_output_write_failure_leaves_no_map(cli: Any, tmp_path: Path) -> None:
    src = write(tmp_path / "in.txt", "my name is Jo Park")
    mp = tmp_path / "m.json"
    r = cli(["transcript", str(src), "-o", str(tmp_path / "no" / "o.txt"), "--map", str(mp)])
    assert r.code == 2
    assert sorted(p.name for p in tmp_path.iterdir()) == ["in.txt"]


def test_stdout_output_with_map_failure_writes_nothing(cli: Any, tmp_path: Path) -> None:
    src = write(tmp_path / "in.txt", "my name is Jo Park")
    r = cli(["transcript", str(src), "--map", str(tmp_path / "no" / "m.json")])
    assert (r.code, r.out) == (2, b"")


def _fail_replace(monkeypatch: pytest.MonkeyPatch, dst: Path) -> None:
    real = os.replace

    def replace(src: str, target: str) -> None:
        if Path(target) == dst:
            raise OSError(13, "Access is denied")
        real(src, target)

    monkeypatch.setattr("piigex.cli.os.replace", replace)


def test_output_rename_failure_restores_old_map(
    cli: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out, mp = tmp_path / "o.txt", tmp_path / "m.json"
    first = write(tmp_path / "a.txt", "my name is Ana Ruiz")
    assert cli(["transcript", str(first), "-o", str(out), "--map", str(mp)]).code == 0
    old_out, old_map = out.read_bytes(), mp.read_bytes()
    second = write(tmp_path / "b.txt", "my name is Marta Nunez, hi")
    _fail_replace(monkeypatch, out)
    r = cli(["transcript", str(second), "-o", str(out), "--map", str(mp)])
    assert r.code == 2 and "nothing written" in r.err
    assert (out.read_bytes(), mp.read_bytes()) == (old_out, old_map)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["a.txt", "b.txt", "m.json", "o.txt"]


def test_output_rename_failure_removes_new_map(
    cli: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = write(tmp_path / "in.txt", "my name is Jo Park")
    out = tmp_path / "o.txt"
    _fail_replace(monkeypatch, out)
    r = cli(["transcript", str(src), "-o", str(out), "--map", str(tmp_path / "m.json")])
    assert r.code == 2 and "nothing written" in r.err
    assert sorted(p.name for p in tmp_path.iterdir()) == ["in.txt"]


def test_failed_rollback_names_the_stale_file(
    cli: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out, mp = tmp_path / "o.txt", tmp_path / "m.json"
    first = write(tmp_path / "a.txt", "my name is Ana Ruiz")
    assert cli(["transcript", str(first), "-o", str(out), "--map", str(mp)]).code == 0
    second = write(tmp_path / "b.txt", "my name is Marta Nunez, hi")
    real = os.replace
    seen = {"map": 0}

    def replace(src: str, target: str) -> None:
        if Path(target) == out:
            raise OSError(13, "Access is denied")
        if Path(target) == mp:
            seen["map"] += 1
            if seen["map"] >= 2:
                raise OSError(13, "Access is denied")
        real(src, target)

    monkeypatch.setattr("piigex.cli.os.replace", replace)
    r = cli(["transcript", str(second), "-o", str(out), "--map", str(mp)])
    assert r.code == 2
    assert str(mp) in r.err and "delete it" in r.err and "nothing written" not in r.err
    assert not [p for p in tmp_path.iterdir() if p.suffix == ".tmp"]


def test_stdout_is_written_after_the_map(
    cli: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = write(tmp_path / "in.txt", "my name is Jo Park")
    mp = tmp_path / "m.json"
    _fail_replace(monkeypatch, mp)
    r = cli(["transcript", str(src), "--map", str(mp)])
    assert (r.code, r.out) == (2, b"")


def test_restore_invalid_utf16_reply_with_utf16_map_exit_2(cli: Any, tmp_path: Path) -> None:
    mp = tmp_path / "m.json"
    mp.write_text(
        json.dumps({"piigex_map": 1, "source_encoding": "utf-16-le", "tokens": {}}),
        encoding="utf-8",
    )
    reply = tmp_path / "r.txt"
    reply.write_bytes(b"\xff\xfe\x00\xd8a\x00")
    r = cli(["restore", str(reply), "--map", str(mp)])
    assert r.code == 2 and "not valid UTF-16-LE" in r.err


def test_staging_failure_removes_temp_files(
    cli: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = write(tmp_path / "in.txt", "my name is Jo Park")

    def fail(fd: int) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr("piigex.cli.os.fsync", fail)
    r = cli(
        ["transcript", str(src), "-o", str(tmp_path / "o.txt"), "--map", str(tmp_path / "m.json")]
    )
    assert r.code == 2 and "No space left" in r.err
    assert sorted(p.name for p in tmp_path.iterdir()) == ["in.txt"]


def test_brief_windows_rename_lock_is_retried(
    cli: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A scanner holding the new map for a moment must not fail the run.
    real = os.replace
    fails = {"n": 2}

    def replace(src: str, target: str) -> None:
        if Path(target).name == "m.json" and fails["n"]:
            fails["n"] -= 1
            raise PermissionError(13, "Access is denied")
        real(src, target)

    monkeypatch.setattr("piigex.cli.os.replace", replace)
    monkeypatch.setattr("piigex.cli._WINDOWS", True)
    monkeypatch.setattr("piigex.cli._REPLACE_DELAYS", (0.0,) * 5)
    src = write(tmp_path / "in.txt", "my name is Jo Park")
    out, mp = tmp_path / "o.txt", tmp_path / "m.json"
    assert cli(["transcript", str(src), "-o", str(out), "--map", str(mp)]).code == 0
    assert fails["n"] == 0 and "Jo Park" not in out.read_text(encoding="utf-8")
    assert "Jo Park" in mp.read_text(encoding="utf-8")


def test_lasting_rename_lock_still_fails(
    cli: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = {"n": 0}

    def replace(src: str, target: str) -> None:
        calls["n"] += 1
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr("piigex.cli.os.replace", replace)
    monkeypatch.setattr("piigex.cli._WINDOWS", True)
    monkeypatch.setattr("piigex.cli._REPLACE_DELAYS", (0.0,) * 5)
    src = write(tmp_path / "in.txt", "my name is Jo Park")
    out = tmp_path / "o.txt"
    r = cli(["transcript", str(src), "-o", str(out), "--map", str(tmp_path / "m.json")])
    assert r.code == 2 and "nothing written" in r.err
    assert calls["n"] == 6
    assert sorted(x.name for x in tmp_path.iterdir()) == ["in.txt"]


# --- names file and keep list --------------------------------------------------------------

PEOPLE = "Ana Costa met Marta Núñez and Jo Park.\nDeniz Kaya was not there.\n"
WARM = "Hello Costa Rica!\nCosta Rica is warm.\n"


def _report_of(err: str) -> dict[str, Any]:
    report: dict[str, Any] = json.loads(err[err.index("{") : err.rindex("}") + 1])
    return report


def _run_files(cli: Any, tmp_path: Path, args: list[str], tag: str) -> tuple[Run, bytes, bytes]:
    out, mp = tmp_path / f"{tag}.out", tmp_path / f"{tag}.json"
    r = cli([*args, "-o", str(out), "--map", str(mp)])
    return r, out.read_bytes(), mp.read_bytes()


def test_names_file_equals_repeated_name(cli: Any, tmp_path: Path) -> None:
    src = write(tmp_path / "chat.txt", PEOPLE)
    names = tmp_path / "names.txt"
    names.write_bytes(
        b"\xef\xbb\xbf# people in this chat\r\nAna Costa\r\n\r\n   \r\n"
        b"  Marta N\xc3\xba\xc3\xb1ez  \r\n  # Deniz Kaya\r\nJo Park"
    )
    a, out_a, map_a = _run_files(
        cli, tmp_path, ["transcript", str(src), "--names-file", str(names)], "a"
    )
    flags = ["--name", "Ana Costa", "--name", "Marta Núñez", "--name", "Jo Park"]
    b, out_b, map_b = _run_files(cli, tmp_path, ["transcript", str(src), *flags], "b")
    assert a.code == b.code == 0
    assert out_a == out_b and map_a == map_b
    text = out_a.decode("utf-8")
    assert text == ("{{PERSON_1}} met {{PERSON_2}} and {{PERSON_3}}.\nDeniz Kaya was not there.\n")
    assert "are in both" not in a.err


def test_names_file_joins_name_and_repeats(cli: Any, tmp_path: Path) -> None:
    src = write(tmp_path / "chat.txt", PEOPLE)
    one = write(tmp_path / "one.txt", "Ana Costa\n")
    two = write(tmp_path / "two.txt", "Jo Park\nAna Costa\n")
    args = ["transcript", str(src), "--names-file", str(one), "--names-file", str(two)]
    r = cli([*args, "--name", "Deniz Kaya", "--name", "Marta Núñez"])
    assert r.code == 0
    assert r.text == (
        "{{PERSON_1}} met {{PERSON_2}} and {{PERSON_3}}.\n{{PERSON_4}} was not there.\n"
    )


def _bad_list(kind: str, tmp_path: Path, src: Path, out: Path, mp: Path) -> str:
    if kind == "missing":
        return str(tmp_path / "nope.txt")
    if kind == "directory":
        d = tmp_path / "adir"
        d.mkdir()
        return str(d)
    if kind == "not-utf8":
        bad = tmp_path / "bad.txt"
        bad.write_bytes(b"Ana Costa\nMarta N\xfa\xf1ez\n")
        return str(bad)
    if kind == "stdin":
        return "-"
    target = out if kind == "output" else mp
    target.write_bytes(b"Ana Costa\n")
    return str(target)


@pytest.mark.parametrize(
    ("option", "what"), [("--names-file", "names file"), ("--keep-file", "keep file")]
)
@pytest.mark.parametrize("kind", ["missing", "directory", "not-utf8", "stdin", "output", "map"])
def test_bad_list_file_exits_2_and_writes_nothing(
    cli: Any, tmp_path: Path, option: str, what: str, kind: str
) -> None:
    src = write(tmp_path / "chat.txt", PEOPLE)
    out, mp = tmp_path / "out.txt", tmp_path / "map.json"
    path = _bad_list(kind, tmp_path, src, out, mp)
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir() if p.is_file()}
    r = cli(["transcript", str(src), option, path, "-o", str(out), "--map", str(mp)])
    assert r.code == 2
    assert r.out == b""
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir() if p.is_file()} == before
    assert "nothing written" in r.err
    assert r.err.count("\n") == 1
    if kind == "stdin":
        assert f"{option} needs a file path, not '-'" in r.err
    else:
        assert what in r.err and path in r.err
    if kind == "not-utf8":
        assert r.err == f"piigex: cannot read {what} {path}: not UTF-8; nothing written\n"
    for leak in ("Ana", "Costa", "Marta", "xfa", "0xfa", "250", "byte", "position", "Errno"):
        assert leak not in r.err.replace(path, "")


def test_keep_on_the_command_line(cli: Any, tmp_path: Path) -> None:
    src = write(tmp_path / "chat.txt", WARM)
    r = cli(["transcript", str(src)])
    assert (r.code, r.text) == (0, "Hello {{PERSON_1}}!\n{{PERSON_1}} is warm.\n")
    r = cli(["transcript", str(src), "--keep", "Costa Rica"])
    assert (r.code, r.text) == (0, WARM)
    r = cli(["transcript", str(src), "--keep", "COSTA RICA"])
    assert (r.code, r.text) == (0, WARM)


def test_keep_file(cli: Any, tmp_path: Path) -> None:
    src = write(tmp_path / "chat.txt", WARM + "Thanks Visual Studio!\nVisual Studio is open.\n")
    keep = tmp_path / "keep.txt"
    keep.write_bytes(b"\xef\xbb\xbf# places and products\r\nCosta Rica\r\n\r\nvisual studio\r\n")
    r = cli(["transcript", str(src), "--keep-file", str(keep), "--report"])
    assert r.code == 0
    assert r.text == src.read_text(encoding="utf-8")
    assert _report_of(r.err)["kept"] == 2
    assert "Costa" not in r.err and "Visual" not in r.err


def test_report_shows_kept(cli: Any, tmp_path: Path) -> None:
    src = write(tmp_path / "chat.txt", WARM)
    assert _report_of(cli(["transcript", str(src), "--report"]).err)["kept"] == 0
    r = cli(["transcript", str(src), "--report", "--keep", "Costa Rica", "--keep", "Jo Park"])
    assert _report_of(r.err)["kept"] == 1


@pytest.mark.parametrize("name", ["Costa Rica", "Costa", "Ana Costa"])
def test_seed_wins_over_keep_with_one_warning(cli: Any, tmp_path: Path, name: str) -> None:
    src = write(tmp_path / "chat.txt", WARM + "my name is Ana Costa\nI spoke with Dr Costa.\n")
    base = ["transcript", str(src), "--name", name]
    a, out_a, map_a = _run_files(cli, tmp_path, base, "a")
    b, out_b, map_b = _run_files(cli, tmp_path, [*base, "--keep", name], "b")
    assert a.code == b.code == 0
    assert out_a == out_b and map_a == map_b
    line = "piigex: warning: 1 name(s) are in both --name and --keep; they are redacted\n"
    assert b.err.count("are in both --name and --keep") == 1
    assert line in b.err
    assert "are in both" not in a.err
    for word in name.split():
        assert word not in b.err


def test_overlap_warning_counts_folded_names_from_files(cli: Any, tmp_path: Path) -> None:
    src = write(tmp_path / "chat.txt", PEOPLE)
    names = write(tmp_path / "names.txt", "Ana Costa\nJo Park\n")
    keep = write(tmp_path / "keep.txt", "ana  costa\nJO PARK\nCosta Rica\n")
    r = cli(
        [
            "transcript",
            str(src),
            "--names-file",
            str(names),
            "--keep-file",
            str(keep),
            "--name",
            "Marta Núñez",
            "--keep",
            "Marta Nunez",
        ]
    )
    assert r.code == 0
    assert r.err.count("are in both") == 1
    assert "warning: 3 name(s) are in both --name and --keep" in r.err
    assert r.text.startswith("{{PERSON_1}} met {{PERSON_2}} and {{PERSON_3}}.")


def test_self_is_not_compared_with_keep(
    cli: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        capture, "read_self_identity", lambda: SelfIdentity("Ana Costa", None, None)
    )
    src = write(tmp_path / "chat.txt", PEOPLE)
    r = cli(["transcript", str(src), "--self", "--keep", "Ana Costa"])
    assert r.code == 0
    assert "are in both" not in r.err
    assert r.text.startswith("{{PERSON_1}} met")


# Each fixture fails the stray-byte audit when only the main registry gets the keep list.


def test_keep_reaches_the_shadow_registry(cli: Any, tmp_path: Path) -> None:
    src = tmp_path / "mixed.txt"
    src.write_bytes("Café crème à la façon.\n".encode() + b"Hello Bogot\xe1 Rica!\n")
    out = tmp_path / "out.txt"
    r = cli(["transcript", str(src), "-o", str(out), "--report"])
    assert r.code == 1 and not out.exists()
    assert _report_of(r.err)["encoding"] == "utf-8+surrogateescape"
    r = cli(["transcript", str(src), "-o", str(out), "--keep", "Bogotá Rica"])
    assert r.code == 0
    assert out.read_bytes() == src.read_bytes()


def test_keep_reaches_the_utf8_registry(cli: Any, tmp_path: Path) -> None:
    src = tmp_path / "cp1252.txt"
    src.write_bytes(b"Caf\xe9 cr\xe8me \xe0 la fa\xe7on.\nHello Bogot\xc3\xa1 Rica!\n")
    out = tmp_path / "out.txt"
    r = cli(["transcript", str(src), "-o", str(out), "--report"])
    assert r.code == 1 and not out.exists()
    assert _report_of(r.err)["encoding"] == "cp1252"
    r = cli(["transcript", str(src), "-o", str(out), "--keep", "Bogotá Rica"])
    assert r.code == 0
    assert out.read_bytes() == src.read_bytes()
