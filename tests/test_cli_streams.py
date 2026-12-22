"""Standard streams that are files, closed or failing, for every command."""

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

DNI = "12345678Z"
TEXT = f"DNI {DNI} here\n".encode()
SCRUBBED = b"DNI {{ES_DNI_1}} here\n"
MAP = json.dumps(
    {"piigex_map": 1, "tokens": {"{{ES_DNI_1}}": {"kind": "es_dni", "value": DNI}}}
).encode()

COMMANDS = {
    "scrub": ["scrub", "in.txt"],
    "scan": ["scan", "in.txt"],
    "transcript": ["transcript", "in.txt"],
    "restore": ["restore", "reply.txt", "--map", "old.json"],
}
WRITES_MAP = ("scrub", "transcript")


@pytest.fixture()
def work(tmp_path: Path) -> Path:
    (tmp_path / "in.txt").write_bytes(TEXT)
    (tmp_path / "reply.txt").write_bytes(SCRUBBED)
    (tmp_path / "old.json").write_bytes(MAP)
    return tmp_path


def _files(work: Path) -> dict[str, bytes]:
    return {f.name: f.read_bytes() for f in work.iterdir()}


def _proc(work: Path, args: list[str], **streams: Any) -> subprocess.CompletedProcess[bytes]:
    # Buffered as for a user, so a failed write is still pending when Python exits.
    env = {k: v for k, v in os.environ.items() if k != "PYTHONUNBUFFERED"}
    return subprocess.run(
        [sys.executable, "-m", "piigex", *args],
        cwd=work,
        env=env,
        stderr=subprocess.PIPE,
        timeout=120,
        **{"stdin": subprocess.DEVNULL, "stdout": subprocess.PIPE, **streams},
    )


@pytest.mark.parametrize(
    ("args", "source", "message"),
    [
        (["transcript", "-", "--map", "in.txt"], "in.txt", "the map over the input"),
        (["transcript", "-", "-o", "in.txt"], "in.txt", "the output over the input"),
        (["scrub", "-", "-o", "in.txt"], "in.txt", "the output over the input"),
        (
            ["restore", "-", "--map", "old.json", "-o", "reply.txt"],
            "reply.txt",
            "the output over the input",
        ),
    ],
)
def test_redirected_input_is_not_overwritten(
    work: Path, args: list[str], source: str, message: str
) -> None:
    before = _files(work)
    with (work / source).open("rb") as fh:
        p = _proc(work, args, stdin=fh)
    assert p.returncode == 2 and p.stdout == b""
    assert p.stderr.decode().strip() == f"piigex: refusing to write {message}; nothing written"
    assert _files(work) == before


@pytest.mark.parametrize("command", WRITES_MAP)
def test_map_over_redirected_stdout_is_refused(work: Path, command: str) -> None:
    before = _files(work)
    with (work / "z.txt").open("wb") as fh:
        p = _proc(work, [command, "in.txt", "--map", "z.txt"], stdout=fh)
    assert p.returncode == 2 and b"the map over the file standard output goes to" in p.stderr
    assert _files(work) == {**before, "z.txt": b""}


@pytest.mark.parametrize("redirected", [True, False])
def test_restore_does_not_write_over_its_map(work: Path, redirected: bool) -> None:
    before = _files(work)
    args = COMMANDS["restore"]
    if redirected:
        with (work / "old.json").open("ab") as fh:
            p = _proc(work, args, stdout=fh)
    else:
        p = _proc(work, [*args, "-o", "old.json"])
    assert p.returncode == 2
    assert p.stderr.decode().strip() == (
        "piigex: refusing to write the output over the map; nothing written"
    )
    assert _files(work) == before


def _check_failed_stdout(p: subprocess.CompletedProcess[bytes], command: str) -> None:
    # Not 120, the status Python exits with when its own flush at exit fails.
    assert p.returncode == 2
    err = p.stderr.decode()
    assert err.startswith("piigex: cannot write to standard output: ")
    assert err.count("\n") == 1 and "nothing written" not in err
    assert ("; no map was kept" in err) == (command in WRITES_MAP)


@pytest.mark.skipif(not os.path.exists("/dev/full"), reason="needs /dev/full")
@pytest.mark.parametrize("existing", [True, False])
@pytest.mark.parametrize("command", COMMANDS)
def test_full_stdout(work: Path, command: str, existing: bool) -> None:
    before = _files(work)
    mp = ["--map", "old.json" if existing else "new.json"] if command in WRITES_MAP else []
    with open("/dev/full", "wb") as fh:
        p = _proc(work, [*COMMANDS[command], *mp], stdout=fh)
    _check_failed_stdout(p, command)
    assert _files(work) == before


@pytest.mark.skipif(os.name != "posix", reason="Windows reports a closed pipe differently")
@pytest.mark.parametrize("command", COMMANDS)
def test_closed_pipe_on_stdout(work: Path, command: str) -> None:
    before = _files(work)
    mp = ["--map", "new.json"] if command in WRITES_MAP else []
    reader, writer = os.pipe()
    os.close(reader)
    try:
        p = _proc(work, [*COMMANDS[command], *mp], stdout=writer)
    finally:
        os.close(writer)
    _check_failed_stdout(p, command)
    assert _files(work) == before


def _main(monkeypatch: pytest.MonkeyPatch, args: list[str], closed: str) -> tuple[int, str]:
    # Python sets a standard stream that was closed at startup (>&-) to None.
    err = io.StringIO()
    streams = {
        "stdin": io.TextIOWrapper(io.BytesIO(TEXT), encoding="utf-8"),
        "stdout": io.TextIOWrapper(io.BytesIO(), encoding="utf-8"),
        "stderr": err,
        closed: None,
    }
    for name, stream in streams.items():
        monkeypatch.setattr(sys, name, stream)
    try:
        main(args)
    except SystemExit as exc:
        return int(exc.code or 0), err.getvalue()
    return 0, err.getvalue()


@pytest.mark.parametrize("command", COMMANDS)
def test_closed_stdout(monkeypatch: pytest.MonkeyPatch, work: Path, command: str) -> None:
    monkeypatch.chdir(work)
    before = _files(work)
    mp = ["--map", "new.json"] if command in WRITES_MAP else []
    args = [*COMMANDS[command], *mp]
    code, err = _main(monkeypatch, args, "stdout")
    assert code == 2 and err.startswith("piigex: standard output is closed")
    assert _files(work) == before
    if command != "scan":
        assert _main(monkeypatch, [*args, "-o", "out.txt"], "stdout")[0] == 0
        assert (work / "out.txt").exists()


@pytest.mark.parametrize("command", COMMANDS)
def test_closed_stdin(monkeypatch: pytest.MonkeyPatch, work: Path, command: str) -> None:
    monkeypatch.chdir(work)
    before = _files(work)
    name, _, *rest = COMMANDS[command]
    code, err = _main(monkeypatch, [name, "-", *rest], "stdin")
    assert code == 2 and err.startswith("piigex: standard input is closed")
    assert _files(work) == before
    assert _main(monkeypatch, COMMANDS[command], "stdin")[0] == 0


def test_closed_stderr(monkeypatch: pytest.MonkeyPatch, work: Path) -> None:
    monkeypatch.chdir(work)
    args = [*COMMANDS["transcript"], "--report", "-o", "out.txt"]
    assert _main(monkeypatch, args, "stderr") == (0, "")
    assert (work / "out.txt").read_bytes() == SCRUBBED


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (b"[" * 200_000 + b"]" * 200_000, "nesting too deep"),
        (b'{"piigex_map": 1, "n": ' + b"1" * 5000 + b"}", "number too long"),
    ],
)
def test_restore_map_json_out_of_limits(work: Path, data: bytes, reason: str) -> None:
    (work / "bad.json").write_bytes(data)
    p = _proc(work, ["restore", "reply.txt", "--map", "bad.json", "-o", "out.txt"])
    assert p.returncode == 2
    assert p.stderr.decode().strip() == f"piigex: the map is not valid JSON: {reason}"
    assert not (work / "out.txt").exists()


def test_scrub_map_leaves_a_token_literal_alone(work: Path) -> None:
    (work / "in.txt").write_bytes(b"template {{ES_DNI_1}} real " + DNI.encode())
    p = _proc(work, ["scrub", "in.txt", "--map", "new.json", "-o", "out.txt"])
    assert p.returncode == 0
    assert (work / "out.txt").read_bytes() == b"template {{ES_DNI_1}} real {{ES_DNI_2}}"
    p = _proc(work, ["restore", "out.txt", "--map", "new.json"])
    assert p.stdout == (work / "in.txt").read_bytes()
