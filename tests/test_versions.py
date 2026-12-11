"""Versions in outputs: piigex --version, piigex_version in maps and reports, 0.9.0 maps."""

from __future__ import annotations

import io
import json
import sys
from importlib.metadata import version as dist_version
from pathlib import Path
from typing import Any

import pytest

import piigex
from piigex import Scrubber, TokenMap, TranscriptRedactor, restore
from piigex import _version as pv
from piigex.cli import main

# All names and identifiers below are fictional or published test samples.

MAPS_090 = Path(__file__).resolve().parent / "fixtures" / "maps_090"
IBAN = "ES9121000418450200051332"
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


# --- the helper ------------------------------------------------------------------------------


def test_piigex_version_is_the_package_version() -> None:
    assert pv.PIIGEX_VERSION == piigex.__version__


def test_stdnum_version_comes_from_metadata() -> None:
    assert pv.stdnum_version() == dist_version("python-stdnum")


def test_stdnum_version_is_unknown_when_metadata_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(name: str) -> str:
        raise OSError("no metadata")

    monkeypatch.setattr(pv, "version", boom)
    pv.stdnum_version.cache_clear()
    try:
        assert pv.stdnum_version() == "unknown"
        assert pv.dist_version("piigex", "0.0.0+unknown") == "0.0.0+unknown"
    finally:
        pv.stdnum_version.cache_clear()


# --- piigex --version ------------------------------------------------------------------------


def test_cli_version_prints_both_versions(cli: Any) -> None:
    r = cli(["--version"])
    assert r.code == 0
    expected = f"piigex {piigex.__version__} (python-stdnum {dist_version('python-stdnum')})"
    assert r.out.decode("utf-8").splitlines() == [expected]


# --- maps ------------------------------------------------------------------------------------


def test_token_map_records_piigex_version() -> None:
    tm = TokenMap()
    Scrubber(stable_tokens=True, token_map=tm).clean(f"{DNI} {IBAN}")
    m = tm.to_map()
    assert m["piigex_version"] == piigex.__version__
    assert m["piigex_map"] == 1
    assert restore("{{ES_DNI_1}} {{IBAN_1}}", m) == f"{DNI} {IBAN}"


def test_scrub_map_file_records_piigex_version(cli: Any, tmp_path: Path) -> None:
    text = (MAPS_090 / "scrub_input.txt").read_bytes()
    out, mp = tmp_path / "out.txt", tmp_path / "map.json"
    r = cli(["scrub", "-o", str(out), "--map", str(mp)], stdin=text)
    assert r.code == 0
    m = json.loads(mp.read_bytes())
    assert m["piigex_version"] == piigex.__version__
    assert str(restore(out.read_text(encoding="utf-8"), m)).encode("utf-8") == text


def test_transcript_map_and_report_record_versions() -> None:
    res = TranscriptRedactor(names=["Ana Ruiz"]).redact_text(f"I am Ana Ruiz, DNI {DNI}.\n")
    assert res.token_map["piigex_version"] == piigex.__version__
    assert json.loads(res.map_json())["piigex_version"] == piigex.__version__
    assert res.report["piigex_version"] == piigex.__version__
    assert res.report["stdnum_version"] == dist_version("python-stdnum")
    assert restore(res.text, res.token_map) == f"I am Ana Ruiz, DNI {DNI}.\n"


def test_cp1252_transcript_map_keeps_source_encoding_and_version() -> None:
    res = TranscriptRedactor(names=["Marta Núñez"]).redact_bytes(
        (MAPS_090 / "cp1252_input.txt").read_bytes()
    )
    assert res.token_map["source_encoding"] == "cp1252"
    assert res.token_map["piigex_version"] == piigex.__version__
    assert res.report["piigex_version"] == piigex.__version__
    assert res.report["encoding"] == "cp1252"


def test_cli_transcript_report_records_versions(cli: Any, tmp_path: Path) -> None:
    src = tmp_path / "chat.md"
    src.write_bytes(f"I am Ana Ruiz, DNI {DNI}.\n".encode())
    out = tmp_path / "out.md"
    r = cli(["transcript", str(src), "--name", "Ana Ruiz", "-o", str(out), "--report"])
    assert r.code == 0
    report = json.loads(r.err[r.err.index("{") : r.err.rindex("}") + 1])
    assert report["piigex_version"] == piigex.__version__
    assert report["stdnum_version"] == dist_version("python-stdnum")


def test_version_field_does_not_change_tokens() -> None:
    tm = TokenMap()
    Scrubber(stable_tokens=True, token_map=tm).clean(f"{DNI} {IBAN} {DNI}")
    m = tm.to_map()
    del m["piigex_version"]
    assert m == json.loads((MAPS_090 / "scrub_map.json").read_bytes()) | {
        "tokens": {
            "{{ES_DNI_1}}": {"kind": "es_dni", "value": DNI},
            "{{IBAN_1}}": {"kind": "intl_iban", "value": IBAN},
        }
    }


def test_restore_ignores_unknown_map_fields() -> None:
    m = json.loads((MAPS_090 / "scrub_map.json").read_bytes())
    m["written_by_a_later_release"] = {"anything": [1, 2]}
    m["tokens"]["{{IBAN_1}}"]["note"] = "ignored"
    assert restore("{{IBAN_1}}", m) == IBAN


# --- maps written by 0.9.0 -------------------------------------------------------------------

UTF8_FIXTURES = [("scrub", "txt"), ("transcript", "md")]
ALL_FIXTURES = [*UTF8_FIXTURES, ("cp1252", "txt")]


def test_090_maps_have_no_version_field() -> None:
    for stem, _ in ALL_FIXTURES:
        m = json.loads((MAPS_090 / f"{stem}_map.json").read_bytes())
        assert m["piigex_map"] == 1 and "piigex_version" not in m
    transcript = json.loads((MAPS_090 / "transcript_map.json").read_bytes())
    assert transcript["tokens"]["{{PERSON_1}}"]["aliases"] == ["Ana", "Ruiz"]
    cp = json.loads((MAPS_090 / "cp1252_map.json").read_bytes())
    assert cp["source_encoding"] == "cp1252"


@pytest.mark.parametrize(("stem", "ext"), UTF8_FIXTURES)
def test_090_map_restores_in_the_library(stem: str, ext: str) -> None:
    m = json.loads((MAPS_090 / f"{stem}_map.json").read_bytes())
    text = (MAPS_090 / f"{stem}_output.{ext}").read_bytes().decode("utf-8")
    expected = (MAPS_090 / f"{stem}_restored.{ext}").read_bytes()
    assert str(restore(text, m)).encode("utf-8") == expected


def test_090_cp1252_map_restores_in_the_library() -> None:
    m = json.loads((MAPS_090 / "cp1252_map.json").read_bytes())
    text = (MAPS_090 / "cp1252_output.txt").read_bytes().decode("cp1252")
    expected = (MAPS_090 / "cp1252_restored.txt").read_bytes()
    assert str(restore(text, m)).encode("cp1252") == expected


@pytest.mark.parametrize(("stem", "ext"), ALL_FIXTURES)
def test_090_map_restores_on_the_cli(cli: Any, tmp_path: Path, stem: str, ext: str) -> None:
    out = tmp_path / f"restored.{ext}"
    r = cli(
        [
            "restore",
            str(MAPS_090 / f"{stem}_output.{ext}"),
            "--map",
            str(MAPS_090 / f"{stem}_map.json"),
            "-o",
            str(out),
        ]
    )
    assert r.code == 0, r.err
    assert out.read_bytes() == (MAPS_090 / f"{stem}_restored.{ext}").read_bytes()


def test_090_scrub_fixture_round_trips_to_the_input() -> None:
    m = json.loads((MAPS_090 / "scrub_map.json").read_bytes())
    text = (MAPS_090 / "scrub_output.txt").read_text(encoding="utf-8")
    assert str(restore(text, m)).encode("utf-8") == (MAPS_090 / "scrub_input.txt").read_bytes()
