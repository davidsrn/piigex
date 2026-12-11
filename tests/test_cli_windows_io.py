"""Windows input: UTF-16 and UTF-32 for scrub and scan, BOM runs, file arguments,
messages that name the path, an empty selection, and file modes."""

from __future__ import annotations

import codecs
import io
import json
import os
import stat
import subprocess
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from piigex import cli as cli_module
from piigex.cli import _same_file, main
from piigex.transcript import capture
from piigex.transcript.capture import SelfIdentity

# Fictional names and published sample identifiers only.

DNI = "12345678Z"
IBAN = "ES9121000418450200051332"
TEXT = f"Marta Núñez, DNI {DNI}, IBAN {IBAN}.\r\nAna Ruiz\r\n"
SCRUBBED = TEXT.replace(DNI, "{{ES_DNI}}").replace(IBAN, "{{IBAN}}")
MAPPED = TEXT.replace(DNI, "{{ES_DNI_1}}").replace(IBAN, "{{IBAN_1}}")
CHAT = f"my name is Marta Núñez\r\nDNI {DNI}, IBAN {IBAN}\r\n"
UUID = "11111111-2222-3333-4444-555555555555"
NUL_ERROR = (
    "input contains NUL characters: it is probably UTF-16 or UTF-32 without a byte "
    "order mark, or binary. Convert it to UTF-8 first"
)
POSIX_ONLY = pytest.mark.skipif(
    sys.platform == "win32", reason="file modes are POSIX; Windows has no mode bits"
)

# name: (prefix bytes, codec, source_encoding the map records)
WITH_BOM: dict[str, tuple[bytes, str, str | None]] = {
    "utf-16-le": (codecs.BOM_UTF16_LE, "utf-16-le", "utf-16-le"),
    "utf-16-be": (codecs.BOM_UTF16_BE, "utf-16-be", "utf-16-be"),
    "utf-32-le": (codecs.BOM_UTF32_LE, "utf-32-le", "utf-32-le"),
    "utf-8-bom": (codecs.BOM_UTF8, "utf-8", None),
    "utf-8-two-boms": (codecs.BOM_UTF8 * 2, "utf-8", None),
    "utf-16-le-two-boms": (codecs.BOM_UTF16_LE * 2, "utf-16-le", "utf-16-le"),
}
WITHOUT_BOM = ["utf-16-le", "utf-16-be", "utf-32-le"]


def enc(text: str, variant: str) -> bytes:
    prefix, codec, _ = WITH_BOM[variant]
    return prefix + text.encode(codec)


class Run:
    def __init__(self, code: int, out: bytes, err: str) -> None:
        self.code = code
        self.out = out
        self.err = err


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
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin), encoding="cp1252"))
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


def listing(path: Path) -> list[str]:
    return sorted(p.name for p in path.iterdir())


# --- scrub, scan and transcript read UTF-16, UTF-32 and BOM runs -------------------------


@pytest.mark.parametrize("variant", list(WITH_BOM))
def test_scrub_keeps_encoding_and_bom(cli: Any, variant: str) -> None:
    r = cli(["scrub"], enc(TEXT, variant))
    assert (r.code, r.err) == (0, "")
    assert r.out == enc(SCRUBBED, variant)


@pytest.mark.parametrize("variant", list(WITH_BOM))
def test_scrub_file_map_and_restore_give_back_the_bytes(
    cli: Any, tmp_path: Path, variant: str
) -> None:
    src, out, mp, back = (tmp_path / n for n in ("in.txt", "out.txt", "m.json", "back.txt"))
    src.write_bytes(enc(TEXT, variant))
    r = cli(["scrub", str(src), "-o", str(out), "--map", str(mp)])
    assert (r.code, r.out) == (0, b""), r.err
    assert out.read_bytes() == enc(MAPPED, variant)
    m = json.loads(mp.read_text(encoding="utf-8"))
    assert m.get("source_encoding") == WITH_BOM[variant][2]
    assert m["tokens"] == {
        "{{ES_DNI_1}}": {"kind": "es_dni", "value": DNI},
        "{{IBAN_1}}": {"kind": "intl_iban", "value": IBAN},
    }
    r = cli(["restore", str(out), "--map", str(mp), "-o", str(back)])
    assert r.code == 0, r.err
    assert back.read_bytes() == src.read_bytes()


@pytest.mark.parametrize("variant", list(WITH_BOM))
def test_scan_offsets_count_after_the_bom_run(cli: Any, variant: str) -> None:
    r = cli(["scan"], enc(TEXT, variant))
    assert r.code == 0, r.err
    matches = json.loads(r.out)
    assert [m["value"] for m in matches] == [DNI, IBAN]
    for m in matches:
        assert TEXT[m["start"] : m["end"]] == m["value"]
    assert matches[0]["start"] == TEXT.index(DNI)


@pytest.mark.parametrize("variant", list(WITH_BOM))
def test_scan_and_scrub_offsets_agree(cli: Any, variant: str) -> None:
    data = enc(TEXT, variant)
    _, codec, _ = WITH_BOM[variant]
    scrubbed = cli(["scrub", "--detectors", "intl_iban"], data).out
    run = 2 if variant.endswith("two-boms") else 1
    text = scrubbed.decode(codec)
    assert text[: run + 1] == "\ufeff" * run + "M"
    [m] = json.loads(cli(["scan", "--detectors", "intl_iban"], data).out)
    assert text[run:][: m["start"]] == TEXT[: m["start"]]


@pytest.mark.parametrize("variant", list(WITH_BOM))
def test_transcript_reads_every_bom_variant(cli: Any, tmp_path: Path, variant: str) -> None:
    src = tmp_path / "chat.txt"
    src.write_bytes(enc(CHAT, variant))
    r = cli(["transcript", str(src)])
    assert r.code == 0, r.err
    prefix, codec, _ = WITH_BOM[variant]
    assert r.out.startswith(prefix)
    text = r.out[len(prefix) :].decode(codec)
    assert "{{PERSON_1}}" in text
    for value in ("Marta", "Núñez", DNI, IBAN):
        assert value not in text


@pytest.mark.parametrize("variant", WITHOUT_BOM)
def test_bomless_wide_input_is_refused(cli: Any, tmp_path: Path, variant: str) -> None:
    data = TEXT.encode(variant)
    out, mp = tmp_path / "out.txt", tmp_path / "m.json"
    r = cli(["scrub", "-o", str(out), "--map", str(mp)], data)
    assert (r.code, r.out, r.err) == (2, b"", f"piigex: {NUL_ERROR}; nothing written\n")
    assert listing(tmp_path) == []
    r = cli(["scrub"], data)
    assert (r.code, r.out) == (2, b"")
    r = cli(["scan"], data)
    assert (r.code, r.out, r.err) == (2, b"", f"piigex: {NUL_ERROR}\n")
    src = tmp_path / "chat.txt"
    src.write_bytes(CHAT.encode(variant))
    r = cli(["transcript", str(src)])
    assert r.code == 2 and "NUL characters" in r.err and r.out == b""


ASCII = f"Ana Ruiz {DNI} {IBAN}\n"


@pytest.mark.parametrize("codec", ["utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"])
def test_bomless_wide_ascii_is_refused(cli: Any, tmp_path: Path, codec: str) -> None:
    # Valid UTF-8 (ASCII and NUL bytes only), so the NUL pattern alone decides.
    data = ASCII.encode(codec)
    r = cli(["scrub"], data)
    assert (r.code, r.out, r.err) == (2, b"", f"piigex: {NUL_ERROR}; nothing written\n")
    r = cli(["scan"], data)
    assert (r.code, r.out, r.err) == (2, b"", f"piigex: {NUL_ERROR}\n")
    src = tmp_path / "chat.txt"
    src.write_bytes(data)
    r = cli(["transcript", str(src)])
    assert r.code == 2 and "NUL characters" in r.err and r.out == b""


@pytest.mark.parametrize(
    "data",
    [
        f"名前 {DNI} 名前".encode("utf-16-le"),
        codecs.BOM_UTF8 + ASCII.encode("utf-16-le"),
        codecs.BOM_UTF8 * 2 + TEXT.encode("utf-16-be"),
    ],
    ids=["cjk-utf-16-le", "utf-8-bom-then-utf-16", "two-utf-8-boms-then-utf-16"],
)
def test_wide_body_is_refused(cli: Any, data: bytes) -> None:
    r = cli(["scrub"], data)
    assert (r.code, r.out, r.err) == (2, b"", f"piigex: {NUL_ERROR}; nothing written\n")
    assert cli(["scan"], data).code == 2


def test_print0_list_is_kept(cli: Any) -> None:
    names = ["./src/piigex/cli.py", "./README.md", "./docs/cli.md", "./tests/x.py", DNI]
    data = "\x00".join(names).encode() + b"\x00"
    r = cli(["scrub"], data)
    assert (r.code, r.out) == (0, data.replace(DNI.encode(), b"{{ES_DNI}}"))


def test_print0_list_of_one_letter_names_is_refused(cli: Any) -> None:
    # Documented edge: every fourth byte is NUL, the pattern of UTF-32.
    r = cli(["scrub"], b"./a\x00./b\x00./c\x00./d\x00")
    assert r.code == 2 and "NUL characters" in r.err


@pytest.mark.parametrize("data", [b"\xe9\x00", b"\x00", "é\x00".encode("utf-16-le")[:6]])
def test_short_input_is_not_refused(cli: Any, data: bytes) -> None:
    r = cli(["scrub"], data)
    assert (r.code, r.out) == (0, data)


def test_utf8_nul_is_kept_and_scanned(cli: Any) -> None:
    r = cli(["scrub"], f"a\x00{DNI}".encode())
    assert (r.code, r.out) == (0, b"a\x00{{ES_DNI}}")
    r = cli(["scan"], f"a\x00{DNI}".encode())
    assert [m["value"] for m in json.loads(r.out)] == [DNI]


def test_cp1252_with_a_nul_is_not_refused(cli: Any) -> None:
    data = "caf\xe9\x00 ".encode("cp1252") + DNI.encode()
    r = cli(["scrub"], data)
    assert r.code == 0 and r.out == b"caf\xe9\x00 {{ES_DNI}}"


def test_scrub_notes_windows_1252(cli: Any) -> None:
    data = f"Marta N\xfa\xf1ez {DNI}\r\n".encode("cp1252")
    r = cli(["scrub"], data)
    assert r.code == 0
    assert r.out == data.replace(DNI.encode(), b"{{ES_DNI}}")
    assert r.err == "piigex: note: input read as Windows-1252\n"


def test_scan_cp1252_offsets_count_bytes(cli: Any) -> None:
    data = f"N\xfa\xf1ez {DNI}".encode("cp1252")
    [m] = json.loads(cli(["scan"], data).out)
    assert (m["start"], m["end"]) == (6, 6 + len(DNI))


def test_bad_bom_length_exits_2(cli: Any) -> None:
    data = codecs.BOM_UTF16_LE + b"a\x00b"
    r = cli(["scrub"], data)
    assert r.code == 2 and "multiple of 2" in r.err and r.err.endswith("; nothing written\n")
    r = cli(["scan"], data)
    assert r.code == 2 and "multiple of 2" in r.err and r.out == b""


# --- --json input ---------------------------------------------------------------------------

PAYLOAD = {"name": "Marta Núñez", "dni": DNI, "iban": IBAN}


@pytest.mark.parametrize(
    "data",
    [
        codecs.BOM_UTF16_LE + json.dumps(PAYLOAD, ensure_ascii=False).encode("utf-16-le"),
        codecs.BOM_UTF16_BE + json.dumps(PAYLOAD, ensure_ascii=False).encode("utf-16-be"),
        codecs.BOM_UTF32_LE + json.dumps(PAYLOAD, ensure_ascii=False).encode("utf-32-le"),
        codecs.BOM_UTF8 * 2 + json.dumps(PAYLOAD, ensure_ascii=False).encode(),
        codecs.BOM_UTF16_LE + ("\ufeff" + json.dumps(PAYLOAD)).encode("utf-16-le"),
    ],
    ids=["utf-16-le", "utf-16-be", "utf-32-le", "two-utf-8-boms", "utf-16-extra-feff"],
)
def test_json_input_with_a_bom(cli: Any, data: bytes) -> None:
    r = cli(["scrub", "--json"], data)
    assert r.code == 0, r.err
    assert not r.out.startswith(codecs.BOM_UTF8)
    assert json.loads(r.out.decode("utf-8")) == {
        "name": "Marta Núñez",
        "dni": "{{ES_DNI}}",
        "iban": "{{IBAN}}",
    }
    r = cli(["scan", "--json"], data)
    assert r.code == 0, r.err
    assert [(m["value"], m["path"]) for m in json.loads(r.out)] == [(DNI, "dni"), (IBAN, "iban")]


def test_json_input_in_windows_1252_exits_2(cli: Any, tmp_path: Path) -> None:
    data = json.dumps(PAYLOAD, ensure_ascii=False).encode("cp1252")
    out = tmp_path / "out.json"
    r = cli(["scrub", "--json", "-o", str(out)], data)
    assert (r.code, r.err) == (2, "piigex: JSON input must be UTF-8; nothing written\n")
    assert listing(tmp_path) == []
    r = cli(["scan", "--json"], data)
    assert (r.code, r.err) == (2, "piigex: JSON input must be UTF-8\n")


def test_scrub_json_map_has_no_source_encoding(cli: Any, tmp_path: Path) -> None:
    mp = tmp_path / "m.json"
    data = codecs.BOM_UTF16_LE + json.dumps(PAYLOAD).encode("utf-16-le")
    r = cli(["scrub", "--json", "--map", str(mp)], data)
    assert r.code == 0
    assert "source_encoding" not in json.loads(mp.read_text(encoding="utf-8"))


@pytest.mark.parametrize("codec", ["utf-16-le", "utf-16-be"])
def test_json_odd_length_utf16_names_the_length(cli: Any, codec: str) -> None:
    bom = codecs.BOM_UTF16_LE if codec == "utf-16-le" else codecs.BOM_UTF16_BE
    data = bom + json.dumps(PAYLOAD).encode(codec) + b"x"
    message = (
        f"input starts with a {codec.upper()} byte order mark but its length is not a "
        "multiple of 2 bytes"
    )
    r = cli(["scrub", "--json"], data)
    assert (r.code, r.err) == (2, f"piigex: {message}; nothing written\n")
    r = cli(["scan", "--json"], data)
    assert (r.code, r.err) == (2, f"piigex: {message}\n")


def test_scrub_does_not_load_the_transcript_package() -> None:
    code = (
        "import io, sys\n"
        "import piigex.cli\n"
        "sys.stdin = io.TextIOWrapper(io.BytesIO(sys.argv[1].encode('utf-16')))\n"
        "piigex.cli.main(['scrub'])\n"
        "names = sorted(m for m in sys.modules if m.startswith('piigex.transcript'))\n"
        "print('\\n' + repr((names, 'piigex._encoding' in sys.modules)))\n"
    )
    p = subprocess.run([sys.executable, "-c", code, f"DNI {DNI}"], capture_output=True, timeout=120)
    assert p.returncode == 0, p.stderr
    assert p.stdout.splitlines()[-1] == b"([], True)"


# --- two BOMs in a JSONL transcript ---------------------------------------------------------


def test_two_bom_jsonl_parses(cli: Any, tmp_path: Path) -> None:
    lines = [
        {
            "type": "user",
            "sessionId": UUID,
            "message": {"role": "user", "content": "Hi, my name is Marta Núñez."},
        },
        {
            "type": "assistant",
            "sessionId": UUID,
            "message": {"role": "assistant", "content": "Ok."},
        },
    ]
    body = "\n".join(json.dumps(x, ensure_ascii=False) for x in lines) + "\n"
    src = tmp_path / "s.jsonl"
    src.write_bytes(codecs.BOM_UTF8 * 2 + body.encode())
    out = tmp_path / "o.jsonl"
    r = cli(["transcript", str(src), "-o", str(out), "--report"])
    assert r.code == 0, r.err
    report = json.loads(r.err[: r.err.rindex("}") + 1])
    assert report["format"] == "jsonl"
    assert report["unparsed_lines"] == 0
    data = out.read_bytes()
    assert data.startswith(codecs.BOM_UTF8 * 2)
    text = data.decode("utf-8")
    assert text.count(UUID) == 2
    assert "Núñez" not in text and "Marta" not in text
    assert "{{PERSON_1}}" in text


# --- IN for scrub and scan ------------------------------------------------------------------


def test_scrub_and_scan_take_a_file(cli: Any, tmp_path: Path) -> None:
    src = tmp_path / "in.txt"
    src.write_bytes(TEXT.encode())
    r = cli(["scrub", str(src)])
    assert (r.code, r.out) == (0, SCRUBBED.encode())
    r = cli(["scrub", "-"], TEXT.encode())
    assert (r.code, r.out) == (0, SCRUBBED.encode())
    r = cli(["scan", str(src)])
    assert [m["value"] for m in json.loads(r.out)] == [DNI, IBAN]
    r = cli(["scan", "-"], TEXT.encode())
    assert [m["value"] for m in json.loads(r.out)] == [DNI, IBAN]
    js = tmp_path / "in.json"
    js.write_bytes(json.dumps(PAYLOAD).encode())
    r = cli(["scrub", "--json", str(js)])
    assert json.loads(r.out)["dni"] == "{{ES_DNI}}"
    out = tmp_path / "out.txt"
    r = cli(["scrub", "--detectors", "es_dni", str(src), "-o", str(out)])
    assert r.code == 0 and out.read_bytes() == TEXT.replace(DNI, "{{ES_DNI}}").encode()


def test_scrub_file_ignores_stdin(cli: Any, tmp_path: Path) -> None:
    src = tmp_path / "in.txt"
    src.write_bytes(f"DNI {DNI}".encode())
    r = cli(["scrub", str(src)], b"other " + IBAN.encode())
    assert r.out == b"DNI {{ES_DNI}}"


@pytest.mark.parametrize("flag", ["-o", "--map"])
def test_scrub_refuses_to_write_over_its_input(cli: Any, tmp_path: Path, flag: str) -> None:
    src = tmp_path / "in.txt"
    src.write_bytes(TEXT.encode())
    r = cli(["scrub", str(src), flag, str(src)])
    what = "output" if flag == "-o" else "map"
    assert (r.code, r.out) == (2, b"")
    assert r.err == f"piigex: refusing to write the {what} over the input; nothing written\n"
    assert src.read_bytes() == TEXT.encode() and listing(tmp_path) == ["in.txt"]
    alias = str(tmp_path / "." / "in.txt")
    r = cli(["scrub", str(src), flag, alias])
    assert r.code == 2 and src.read_bytes() == TEXT.encode()


def test_scrub_missing_input(cli: Any, tmp_path: Path) -> None:
    missing = tmp_path / "nope.txt"
    out = tmp_path / "out.txt"
    r = cli(["scrub", str(missing), "-o", str(out)])
    assert (r.code, r.out) == (2, b"")
    assert r.err == f"piigex: cannot read {missing}: No such file or directory\n"
    assert listing(tmp_path) == []
    r = cli(["scan", str(missing)])
    assert (r.code, r.err) == (2, f"piigex: cannot read {missing}: No such file or directory\n")


# --- messages that name the path ------------------------------------------------------------


def test_messages_name_the_path(cli: Any, tmp_path: Path) -> None:
    src = tmp_path / "in.txt"
    src.write_bytes(TEXT.encode())
    d = tmp_path / "d"
    d.mkdir()
    gone = tmp_path / "no" / "x.txt"
    mp = tmp_path / "m.json"
    mp.write_text(json.dumps({"piigex_map": 1, "tokens": {}}), encoding="utf-8")
    cases: list[tuple[list[str], str]] = [
        (["scrub", str(d)], f"cannot read {d}: is a directory"),
        (["scrub", str(src), "-o", str(d)], f"cannot write {d}: is a directory; nothing written"),
        (
            ["scrub", str(src), "-o", str(gone)],
            f"cannot write {gone}: no such directory; nothing written",
        ),
        (
            ["scrub", str(src), "--map", str(d)],
            f"cannot write map {d}: is a directory; nothing written",
        ),
        (
            ["scrub", str(src), "--map", str(gone)],
            f"cannot write map {gone}: no such directory; nothing written",
        ),
        (["scan", str(d)], f"cannot read {d}: is a directory"),
        (["transcript", str(d)], f"cannot read {d}: is a directory"),
        (
            ["transcript", str(src), "-o", str(d)],
            f"cannot write {d}: is a directory; nothing written",
        ),
        (
            ["transcript", str(src), "-o", str(gone)],
            f"cannot write {gone}: no such directory; nothing written",
        ),
        (
            ["transcript", str(src), "--map", str(d)],
            f"cannot write map {d}: is a directory; nothing written",
        ),
        (
            ["transcript", str(src), "--map", str(gone)],
            f"cannot write map {gone}: no such directory; nothing written",
        ),
        (["restore", str(d), "--map", str(mp)], f"cannot read {d}: is a directory"),
        (["restore", str(src), "--map", str(d)], f"cannot read map {d}: is a directory"),
        (
            ["restore", str(src), "--map", str(gone)],
            f"cannot read map {gone}: No such file or directory",
        ),
        (
            ["restore", str(src), "--map", str(mp), "-o", str(d)],
            f"cannot write {d}: is a directory; nothing written",
        ),
        (
            ["restore", str(src), "--map", str(mp), "-o", str(gone)],
            f"cannot write {gone}: no such directory; nothing written",
        ),
    ]
    for args, message in cases:
        r = cli(args)
        assert (r.code, r.out, r.err) == (2, b"", f"piigex: {message}\n"), args
        assert listing(tmp_path) == ["d", "in.txt", "m.json"], args
        assert listing(d) == [], args


def test_restore_missing_input_names_it(cli: Any, tmp_path: Path) -> None:
    mp = tmp_path / "m.json"
    mp.write_text(json.dumps({"piigex_map": 1, "tokens": {}}), encoding="utf-8")
    missing = tmp_path / "reply.txt"
    r = cli(["restore", str(missing), "--map", str(mp)])
    assert (r.code, r.err) == (2, f"piigex: cannot read {missing}: No such file or directory\n")


# --- an empty selection ---------------------------------------------------------------------


@pytest.mark.parametrize("command", ["scrub", "scan", "transcript"])
@pytest.mark.parametrize("value", [",", " , ,"])
def test_only_empty_detector_entries_exit_2(
    cli: Any, tmp_path: Path, command: str, value: str
) -> None:
    src = tmp_path / "in.txt"
    src.write_bytes(TEXT.encode())
    out = tmp_path / "out.txt"
    args = [command, str(src), "--detectors", value]
    if command != "scan":
        args += ["-o", str(out)]
    r = cli(args)
    assert (r.code, r.out, r.err) == (2, b"", "piigex: no detectors selected\n")
    assert listing(tmp_path) == ["in.txt"]


@pytest.mark.parametrize("command", ["scrub", "scan", "transcript"])
def test_trailing_comma_and_empty_string(cli: Any, tmp_path: Path, command: str) -> None:
    src = tmp_path / "in.txt"
    src.write_bytes(TEXT.encode())
    r = cli([command, str(src), "--detectors", "es_dni,"])
    assert r.code == 0, r.err
    if command == "scan":
        assert [m["value"] for m in json.loads(r.out)] == [DNI]
    else:
        assert b"{{ES_DNI" in r.out and IBAN.encode() in r.out
    r = cli([command, str(src), "--detectors", ""])
    assert r.code == 0, r.err
    if command == "scan":
        assert [m["value"] for m in json.loads(r.out)] == [DNI, IBAN]
    else:
        assert b"{{IBAN" in r.out and IBAN.encode() not in r.out


@pytest.mark.parametrize("command", ["scrub", "scan", "transcript"])
def test_empty_detectors_and_unknown_region_in_one_message(
    cli: Any, tmp_path: Path, command: str
) -> None:
    src = tmp_path / "in.txt"
    src.write_bytes(TEXT.encode())
    r = cli([command, str(src), "--detectors", ",", "--regions", "zz"])
    assert (r.code, r.out) == (2, b"")
    assert r.err == "piigex: unknown region code(s): 'zz'; no detectors selected\n"


# --- P3: same file by case ------------------------------------------------------------------


def _case_insensitive(directory: Path) -> bool:
    probe = directory / "probe.txt"
    probe.write_bytes(b"")
    try:
        return (directory / "PROBE.TXT").exists()
    finally:
        probe.unlink()


def test_same_file_by_parent_case_rule(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    if not _case_insensitive(tmp_path):
        pytest.skip("the temp directory is case-sensitive")
    # As on macOS: normcase changes nothing, the directory still folds case.
    monkeypatch.setattr(os.path, "normcase", lambda p: p)
    assert _same_file(str(tmp_path / "out.json"), str(tmp_path / "OUT.json"))
    assert not _same_file(str(tmp_path / "out.json"), str(tmp_path / "other.json"))
    assert not _same_file(str(tmp_path / "out.json"), str(tmp_path / "no" / "OUT.json"))


def test_case_only_collision_refused(cli: Any, tmp_path: Path) -> None:
    if not _case_insensitive(tmp_path):
        pytest.skip("the temp directory is case-sensitive")
    r = cli(
        ["scrub", "-o", str(tmp_path / "out.json"), "--map", str(tmp_path / "OUT.json")],
        TEXT.encode(),
    )
    assert (r.code, r.out) == (2, b"")
    assert r.err == "piigex: the map and the output must be different files; nothing written\n"
    assert listing(tmp_path) == []


def test_case_sensitive_directory_accepts_two_files(cli: Any, tmp_path: Path) -> None:
    if _case_insensitive(tmp_path):
        pytest.skip("the temp directory is case-insensitive")
    out, mp = tmp_path / "out.json", tmp_path / "OUT.json"
    r = cli(["scrub", "-o", str(out), "--map", str(mp)], TEXT.encode())
    assert r.code == 0, r.err
    assert listing(tmp_path) == ["OUT.json", "out.json"]
    assert out.read_bytes() == MAPPED.encode()
    assert json.loads(mp.read_text(encoding="utf-8"))["piigex_map"] == 1


# --- P4: file modes -------------------------------------------------------------------------


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@pytest.fixture()
def umask() -> Iterator[Callable[[int], None]]:
    old = os.umask(0o022)
    os.umask(old)

    def set_mask(mask: int) -> None:
        os.umask(mask)

    yield set_mask
    os.umask(old)


@POSIX_ONLY
@pytest.mark.parametrize("mask", [0o022, 0o077, 0o002])
def test_new_map_is_private_and_output_follows_umask(
    cli: Any, tmp_path: Path, umask: Any, mask: int
) -> None:
    umask(mask)
    out, mp = tmp_path / "out.txt", tmp_path / "m.json"
    assert cli(["scrub", "-o", str(out), "--map", str(mp)], TEXT.encode()).code == 0
    assert _mode(mp) == 0o600
    assert _mode(out) == 0o666 & ~mask
    t_out, t_map = tmp_path / "t.txt", tmp_path / "t.json"
    src = tmp_path / "chat.txt"
    src.write_bytes(CHAT.encode())
    assert cli(["transcript", str(src), "-o", str(t_out), "--map", str(t_map)]).code == 0
    assert _mode(t_map) == 0o600
    assert _mode(t_out) == 0o666 & ~mask


@POSIX_ONLY
def test_publishing_over_an_output_keeps_its_mode(cli: Any, tmp_path: Path, umask: Any) -> None:
    umask(0o022)
    out, mp = tmp_path / "out.txt", tmp_path / "m.json"
    out.write_bytes(b"old")
    os.chmod(out, 0o640)
    assert cli(["scrub", "-o", str(out), "--map", str(mp)], TEXT.encode()).code == 0
    assert out.read_bytes() == MAPPED.encode() and _mode(out) == 0o640
    os.chmod(out, 0o604)
    back = tmp_path / "back.txt"
    back.write_bytes(b"old")
    os.chmod(back, 0o660)
    assert cli(["restore", str(out), "--map", str(mp), "-o", str(back)]).code == 0
    assert back.read_bytes() == TEXT.encode() and _mode(back) == 0o660


@POSIX_ONLY
def test_roll_back_restores_the_previous_mode(
    cli: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    out, mp = tmp_path / "out.txt", tmp_path / "m.json"
    mp.write_bytes(b'{"old": "map"}')
    os.chmod(mp, 0o644)
    out.write_bytes(b"old out")
    real = cli_module._replace
    calls: list[str] = []

    def flaky(src: str, dst: str) -> None:
        calls.append(dst)
        if dst == str(out):
            raise PermissionError(13, "Permission denied")
        real(src, dst)

    monkeypatch.setattr(cli_module, "_replace", flaky)
    r = cli(["scrub", "-o", str(out), "--map", str(mp)], TEXT.encode())
    assert r.code == 2 and "nothing written" in r.err
    assert mp.read_bytes() == b'{"old": "map"}' and _mode(mp) == 0o644
    assert out.read_bytes() == b"old out"
    assert listing(tmp_path) == ["m.json", "out.txt"]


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


@POSIX_ONLY
def test_stdout_failure_restores_the_map_mode(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    mp = tmp_path / "m.json"
    mp.write_bytes(b'{"old": "map"}')
    os.chmod(mp, 0o640)
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(TEXT.encode()), encoding="utf-8"))
    monkeypatch.setattr(sys, "stdout", _BrokenStdout())
    monkeypatch.setattr(sys, "stderr", io.StringIO())
    with pytest.raises(SystemExit) as info:
        main(["scrub", "--map", str(mp)])
    assert info.value.code == 2
    assert mp.read_bytes() == b'{"old": "map"}' and _mode(mp) == 0o640
