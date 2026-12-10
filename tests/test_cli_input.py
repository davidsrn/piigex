"""piigex scrub and scan: region codes, how stdin is read, and invalid JSON."""

from __future__ import annotations

import io
import json
import sys
from typing import Any

import pytest

from piigex import Scrubber
from piigex.cli import main

# All identifiers below are published test samples.

IBAN = "GB29NWBK60161331926819"
DNI = "12345678Z"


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
        # cp1252 stands in for a non-UTF-8 locale: stdin must be read as UTF-8 anyway.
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


def _unwrap(help_out: bytes) -> str:
    # argparse wraps help text at spaces and after hyphens.
    return " ".join(help_out.decode().split()).replace("- ", "-")


def test_scrubber_regions_are_case_insensitive() -> None:
    upper = Scrubber(regions=["ES", "IT", "INTL"])
    assert upper.clean(f"DNI {DNI}") == "DNI {{ES_DNI}}"
    assert [d.name for d in upper._detectors] == [
        d.name for d in Scrubber(regions=["es", "it", "intl"])._detectors
    ]


@pytest.mark.parametrize("command", ["scrub", "scan"])
def test_cli_regions_are_case_insensitive(cli: Any, command: str) -> None:
    r = cli([command, "--regions", "ES,IT,intl"], f"DNI {DNI}".encode())
    assert r.code == 0
    if command == "scrub":
        assert r.out == b"DNI {{ES_DNI}}"
    else:
        assert [m["name"] for m in json.loads(r.out)] == ["es_dni"]


def test_regions_help_shows_lowercase_codes(cli: Any) -> None:
    r = cli(["scrub", "--help"])
    help_text = _unwrap(r.out)
    assert "es,it,intl" in help_text and "ES,IT,intl" not in help_text
    assert "case-insensitive" in help_text


@pytest.mark.parametrize("command", ["scrub", "scan"])
@pytest.mark.parametrize("payload", [b'{"a": ', b"[1, 2,]", b"not json"])
def test_invalid_json_exits_2(cli: Any, command: str, payload: bytes) -> None:
    r = cli([command, "--json"], payload)
    assert r.code == 2
    assert r.out == b""
    assert r.err.startswith("piigex: invalid JSON input")
    assert "Traceback" not in r.err


@pytest.mark.parametrize("command", ["scrub", "scan"])
def test_too_deep_json_exits_2(cli: Any, command: str) -> None:
    r = cli([command, "--json"], b"[" * 100_000 + b"]" * 100_000)
    assert r.code == 2
    assert r.err == "piigex: invalid JSON input: nesting too deep" + (
        "; nothing written\n" if command == "scrub" else "\n"
    )


def test_scan_json_drops_byte_order_mark(cli: Any) -> None:
    r = cli(
        ["scan", "--json", "--detectors", "intl_iban"],
        b'\xef\xbb\xbf{"x": "' + IBAN.encode() + b'"}',
    )
    assert r.code == 0
    assert [(m["value"], m["path"]) for m in json.loads(r.out)] == [(IBAN, "x")]


def test_scan_json_must_be_utf8(cli: Any) -> None:
    r = cli(["scan", "--json"], b'{"note": "caf\xe9"}')
    assert r.code == 2 and r.err == "piigex: JSON input must be UTF-8\n"


def test_scan_reads_utf8_and_offsets_skip_the_mark(cli: Any) -> None:
    text = f"Núñez {IBAN}"
    r = cli(["scan", "--detectors", "intl_iban"], b"\xef\xbb\xbf" + text.encode())
    assert r.code == 0
    [m] = json.loads(r.out)
    assert (m["start"], m["end"]) == (6, 6 + len(IBAN))
    assert text[m["start"] : m["end"]] == IBAN


def test_scan_offsets_match_scrub_text(cli: Any) -> None:
    data = b"\xef\xbb\xbfcaf\xc3\xa9 " + IBAN.encode()
    scrubbed = cli(["scrub", "--detectors", "intl_iban"], data).out.decode()
    [m] = json.loads(cli(["scan", "--detectors", "intl_iban"], data).out)
    assert scrubbed[: m["start"]] == "café "


def test_scan_keeps_stray_bytes_without_crashing(cli: Any) -> None:
    r = cli(["scan", "--detectors", "intl_iban"], b"caf\xe9 " + IBAN.encode())
    assert r.code == 0
    assert [m["value"] for m in json.loads(r.out)] == [IBAN]


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        (["scan", "--help"], "scan string values only"),
        (["--help"], "write scrubbed output to stdout or -o"),
        (["--help"], "Replace tokens from a transcript or scrub --map map"),
        (["restore", "--help"], "The token map written by"),
        (["transcript", "--help"], "Do not redact API keys"),
        (["scrub", "--help"], "Use exactly these detectors"),
        (["scrub", "--help"], "Leave these detectors out"),
    ],
)
def test_help_strings(cli: Any, args: list[str], expected: str) -> None:
    r = cli(args)
    assert r.code == 0
    assert expected in _unwrap(r.out)
