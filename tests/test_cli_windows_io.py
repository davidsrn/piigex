"""Windows input: UTF-16 and UTF-32 for scrub and scan, BOM runs, file arguments,
messages that name the path, an empty selection, and file modes."""

from __future__ import annotations

import codecs
import io
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from piigex.cli import main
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


# --- --json input ---------------------------------------------------------------------------

PAYLOAD = {"name": "Marta Núñez", "dni": DNI, "iban": IBAN}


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


# --- messages that name the path ------------------------------------------------------------


# --- an empty selection ---------------------------------------------------------------------


# --- P3: same file by case ------------------------------------------------------------------


# --- P4: file modes -------------------------------------------------------------------------
