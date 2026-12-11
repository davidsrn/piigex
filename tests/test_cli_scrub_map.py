"""piigex scrub with -o/--output and --map, its refusals and its byte handling."""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from piigex.cli import main

# All names and identifiers below are fictional or published test samples.

IBAN = "GB29NWBK60161331926819"
DNI = "12345678Z"
TEXT = f"Marta Núñez paid {IBAN}, DNI {DNI}, again {IBAN}.\n"


class Run:
    def __init__(self, code: int, out: bytes, err: str) -> None:
        self.code = code
        self.out = out
        self.err = err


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


def _proc(args: list[str], stdin: Any, stdout: Any) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-m", "piigex", *args],
        stdin=stdin,
        stdout=stdout,
        stderr=subprocess.PIPE,
        timeout=120,
    )


def test_scrub_output_and_map_then_restore(cli: Any, tmp_path: Path) -> None:
    out, mp = tmp_path / "out.txt", tmp_path / "m.json"
    r = cli(["scrub", "-o", str(out), "--map", str(mp)], TEXT.encode())
    assert (r.code, r.out) == (0, b"")
    assert out.read_text(encoding="utf-8") == (
        "Marta Núñez paid {{IBAN_1}}, DNI {{ES_DNI_1}}, again {{IBAN_1}}.\n"
    )
    m = json.loads(mp.read_text(encoding="utf-8"))
    assert m["piigex_map"] == 1 and "source_encoding" not in m
    assert m["tokens"] == {
        "{{ES_DNI_1}}": {"kind": "es_dni", "value": DNI},
        "{{IBAN_1}}": {"kind": "intl_iban", "value": IBAN},
    }
    back = cli(["restore", str(out), "--map", str(mp)])
    assert back.code == 0 and back.out == TEXT.encode()
    assert "not in the map" not in back.err


def test_scrub_map_to_stdout_implies_stable_tokens(cli: Any, tmp_path: Path) -> None:
    mp = tmp_path / "m.json"
    r = cli(["scrub", "--map", str(mp)], TEXT.encode())
    assert r.code == 0
    assert r.out.decode() == "Marta Núñez paid {{IBAN_1}}, DNI {{ES_DNI_1}}, again {{IBAN_1}}.\n"
    assert len(json.loads(mp.read_text(encoding="utf-8"))["tokens"]) == 2


def test_scrub_output_file_without_map(cli: Any, tmp_path: Path) -> None:
    out = tmp_path / "out.txt"
    r = cli(["scrub", "-o", str(out)], TEXT.encode())
    assert (r.code, r.out) == (0, b"")
    assert (
        out.read_bytes() == "Marta Núñez paid {{IBAN}}, DNI {{ES_DNI}}, again {{IBAN}}.\n".encode()
    )


def test_scrub_map_with_custom_token_format(cli: Any, tmp_path: Path) -> None:
    out, mp = tmp_path / "out.txt", tmp_path / "m.json"
    r = cli(
        ["scrub", "--token-format", "[{name}]", "-o", str(out), "--map", str(mp)], TEXT.encode()
    )
    assert r.code == 0
    assert "[IBAN_1]" in out.read_text(encoding="utf-8")
    back = cli(["restore", str(out), "--map", str(mp)])
    assert back.out == TEXT.encode()


def test_scrub_json_with_map(cli: Any, tmp_path: Path) -> None:
    mp = tmp_path / "m.json"
    payload = json.dumps({"a": f"DNI {DNI}", "b": "DNI 87654321X", "c": IBAN})
    r = cli(["scrub", "--json", "--map", str(mp)], payload.encode())
    assert json.loads(r.out) == {
        "a": "DNI {{ES_DNI_1}}",
        "b": "DNI {{ES_DNI_2}}",
        "c": "{{IBAN_1}}",
    }
    reply = tmp_path / "reply.json"
    reply.write_bytes(r.out)
    back = cli(["restore", str(reply), "--map", str(mp)])
    assert json.loads(back.out) == json.loads(payload)


def test_scrub_cp1252_bytes_round_trip(cli: Any, tmp_path: Path) -> None:
    data = f"Se\xf1ora Mu\xf1oz pag\xf3 {IBAN} \u20ac caf\xe9\r\n".encode("cp1252")
    out, mp = tmp_path / "out.txt", tmp_path / "m.json"
    r = cli(["scrub", "-o", str(out), "--map", str(mp)], data)
    assert r.code == 0
    assert out.read_bytes() == data.replace(IBAN.encode(), b"{{IBAN_1}}")
    m = json.loads(mp.read_text(encoding="utf-8"))
    assert m["source_encoding"] == "cp1252"
    back = tmp_path / "back.txt"
    r = cli(["restore", str(out), "--map", str(mp), "-o", str(back)])
    assert r.code == 0 and back.read_bytes() == data
    to_stdout = cli(["restore", str(out), "--map", str(mp)])
    assert to_stdout.out == data


def test_scrub_stray_bytes_kept_without_map(cli: Any) -> None:
    data = b"caf\xe9 " + IBAN.encode() + b" \xff\n"
    r = cli(["scrub"], data)
    assert r.out == b"caf\xe9 {{IBAN}} \xff\n"


def test_scrub_keeps_a_utf8_bom(cli: Any) -> None:
    r = cli(["scrub"], b"\xef\xbb\xbfMarta N\xc3\xba\xc3\xb1ez " + IBAN.encode())
    assert r.out == b"\xef\xbb\xbf" + "Marta Núñez {{IBAN}}".encode()


def test_scrub_map_dash_refused(cli: Any, tmp_path: Path) -> None:
    out = tmp_path / "out.txt"
    r = cli(["scrub", "--map", "-", "-o", str(out)], TEXT.encode())
    assert r.code == 2 and "not '-'" in r.err and "nothing written" in r.err
    assert r.out == b"" and not out.exists()


def test_scrub_map_equal_to_output_refused(cli: Any, tmp_path: Path) -> None:
    out = tmp_path / "out.txt"
    r = cli(["scrub", "--map", str(out), "-o", str(out)], TEXT.encode())
    assert r.code == 2 and "different files" in r.err
    assert r.out == b"" and not out.exists()
    out.write_bytes(b"old")
    r = cli(["scrub", "--map", str(tmp_path / "." / "out.txt"), "-o", str(out)], TEXT.encode())
    assert r.code == 2 and out.read_bytes() == b"old"


def test_scrub_map_over_stdout_file_refused(tmp_path: Path) -> None:
    out = tmp_path / "out.txt"
    # As the shell does for `piigex scrub --map out.txt > out.txt`.
    with out.open("wb") as fh:
        p = subprocess.run(
            [sys.executable, "-m", "piigex", "scrub", "--map", str(out)],
            input=TEXT.encode(),
            stdout=fh,
            stderr=subprocess.PIPE,
            timeout=120,
        )
    assert p.returncode == 2
    assert b"standard output" in p.stderr
    assert out.read_bytes() == b""
    assert [f.name for f in tmp_path.iterdir()] == ["out.txt"]


def test_scrub_map_over_stdin_file_refused(tmp_path: Path) -> None:
    src = tmp_path / "in.txt"
    src.write_text(TEXT, encoding="utf-8")
    before = src.read_bytes()
    with src.open("rb") as fh:
        p = _proc(["scrub", "--map", str(src)], fh, subprocess.PIPE)
    assert p.returncode == 2 and b"over the input" in p.stderr
    assert p.stdout == b""
    assert src.read_bytes() == before
    assert [f.name for f in tmp_path.iterdir()] == ["in.txt"]


def test_scrub_output_over_stdin_file_refused(tmp_path: Path) -> None:
    src, mp = tmp_path / "in.txt", tmp_path / "m.json"
    src.write_text(TEXT, encoding="utf-8")
    before = src.read_bytes()
    with src.open("rb") as fh:
        p = _proc(["scrub", "-o", str(src), "--map", str(mp)], fh, subprocess.PIPE)
    assert p.returncode == 2 and b"output over the input" in p.stderr
    assert src.read_bytes() == before and not mp.exists()


def test_scrub_from_redirected_file_with_map(tmp_path: Path) -> None:
    src, out, mp = tmp_path / "in.txt", tmp_path / "out.txt", tmp_path / "m.json"
    src.write_text(TEXT, encoding="utf-8")
    with src.open("rb") as fh:
        p = _proc(["scrub", "-o", str(out), "--map", str(mp)], fh, subprocess.PIPE)
    assert p.returncode == 0, p.stderr
    assert "{{IBAN_1}}" in out.read_text(encoding="utf-8")
    back = subprocess.run(
        [sys.executable, "-m", "piigex", "restore", str(out), "--map", str(mp)],
        capture_output=True,
        timeout=120,
    )
    assert back.returncode == 0 and back.stdout == src.read_bytes()


def test_scrub_unwritable_output_writes_nothing(cli: Any, tmp_path: Path) -> None:
    mp = tmp_path / "m.json"
    r = cli(["scrub", "-o", str(tmp_path / "no" / "out.txt"), "--map", str(mp)], TEXT.encode())
    assert r.code == 2 and "nothing written" in r.err
    assert not mp.exists()
    assert [f.name for f in tmp_path.iterdir()] == []


def test_scrub_json_lone_surrogate_value_exits_2(cli: Any, tmp_path: Path) -> None:
    mp, out = tmp_path / "m.json", tmp_path / "out.json"
    payload = b'{"note": "password=\'ab\\ud800cdefg\' and 12345678Z"}'
    args = ["scrub", "--json", "--detectors", "secrets_assignment,es_dni", "--map", str(mp)]
    r = cli(args, payload)
    assert r.code == 2 and "lone surrogate" in r.err and "nothing written" in r.err
    assert r.out == b"" and not mp.exists()
    r = cli([*args, "-o", str(out)], payload)
    assert r.code == 2 and not mp.exists() and not out.exists()
    assert [f.name for f in tmp_path.iterdir()] == []


def test_scrub_json_input_must_be_utf8(cli: Any, tmp_path: Path) -> None:
    mp, out = tmp_path / "m.json", tmp_path / "out.json"
    payload = b'{"note": "caf\xe9 ' + IBAN.encode() + b'"}'
    r = cli(["scrub", "--json", "-o", str(out), "--map", str(mp)], payload)
    assert r.code == 2 and "JSON input must be UTF-8" in r.err and "nothing written" in r.err
    assert r.out == b"" and [f.name for f in tmp_path.iterdir()] == []
    assert cli(["scrub", "--json"], payload).code == 2
    ok = cli(["scrub", "--json"], b'\xef\xbb\xbf{"note": "caf\xc3\xa9"}')
    assert ok.code == 0 and json.loads(ok.out) == {"note": "café"}


@pytest.mark.parametrize("eol", [b"\n", b"\r\n", b"\r"])
def test_scrub_keeps_line_endings(cli: Any, tmp_path: Path, eol: bytes) -> None:
    data = b"a " + IBAN.encode() + eol + b"b" + eol
    assert cli(["scrub"], data).out == b"a {{IBAN}}" + eol + b"b" + eol
    out = tmp_path / "out.txt"
    cli(["scrub", "-o", str(out)], data)
    assert out.read_bytes() == b"a {{IBAN}}" + eol + b"b" + eol


def test_scrub_rejects_undelimited_token_format_with_map(cli: Any, tmp_path: Path) -> None:
    mp = tmp_path / "m.json"
    r = cli(["scrub", "--token-format", "{name}", "--map", str(mp)], TEXT.encode())
    assert r.code == 2 and "--map" in r.err and "nothing written" in r.err
    assert r.out == b"" and not mp.exists()
    plain = cli(["scrub", "--token-format", "{name}"], f"x {IBAN}".encode())
    assert plain.code == 0 and plain.out == b"x IBAN"


class _BrokenBuffer:
    def write(self, data: bytes) -> int:
        raise BrokenPipeError(32, "Broken pipe")

    def flush(self) -> None:
        pass


class _BrokenStdout:
    buffer = _BrokenBuffer()

    def write(self, text: str) -> int:
        raise BrokenPipeError(32, "Broken pipe")

    def flush(self) -> None:
        pass


@pytest.mark.parametrize("existing", [None, b'{"old": "map"}'])
def test_scrub_stdout_failure_rolls_back_map(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, existing: bytes | None
) -> None:
    mp = tmp_path / "m.json"
    if existing is not None:
        mp.write_bytes(existing)
    err = io.StringIO()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(TEXT.encode()), encoding="utf-8"))
    monkeypatch.setattr(sys, "stdout", _BrokenStdout())
    monkeypatch.setattr(sys, "stderr", err)
    with pytest.raises(SystemExit) as info:
        main(["scrub", "--map", str(mp)])
    assert info.value.code == 2
    message = err.getvalue()
    assert "standard output" in message and "no map was kept" in message
    assert "nothing written" not in message
    if existing is None:
        assert not mp.exists()
    else:
        assert mp.read_bytes() == existing
    assert [f.name for f in tmp_path.iterdir()] == ([] if existing is None else ["m.json"])


def test_scrub_stdout_failure_without_map(monkeypatch: pytest.MonkeyPatch) -> None:
    err = io.StringIO()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(TEXT.encode()), encoding="utf-8"))
    monkeypatch.setattr(sys, "stdout", _BrokenStdout())
    monkeypatch.setattr(sys, "stderr", err)
    with pytest.raises(SystemExit) as info:
        main(["scrub"])
    assert info.value.code == 2
    assert "cannot write to standard output" in err.getvalue()
    assert "map" not in err.getvalue()


@pytest.mark.parametrize("existing", [None, b'{"old": "map"}'])
def test_scrub_closed_stdout_leaves_map_alone(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, existing: bytes | None
) -> None:
    # As with `piigex scrub --map m.json < in.txt >&-`.
    mp = tmp_path / "m.json"
    if existing is not None:
        mp.write_bytes(existing)
    err = io.StringIO()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(TEXT.encode()), encoding="utf-8"))
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", err)
    with pytest.raises(SystemExit) as info:
        main(["scrub", "--map", str(mp)])
    assert info.value.code == 2
    assert "standard output is closed" in err.getvalue() and "nothing written" in err.getvalue()
    assert [f.name for f in tmp_path.iterdir()] == ([] if existing is None else ["m.json"])
    if existing is not None:
        assert mp.read_bytes() == existing
    out = tmp_path / "out.txt"
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(TEXT.encode()), encoding="utf-8"))
    main(["scrub", "--map", str(mp), "-o", str(out)])
    assert "{{IBAN_1}}" in out.read_text(encoding="utf-8")
