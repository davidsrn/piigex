"""Unknown region codes and detector names fail closed in Python and on the CLI."""

from __future__ import annotations

import io
import sys
from pathlib import Path
from typing import Any

import pytest

from piigex import Scrubber, TranscriptRedactor
from piigex.cli import main
from piigex.detectors import get_detectors, get_registry
from piigex.presets import SECRET_DETECTORS
from piigex.transcript import capture
from piigex.transcript.capture import SelfIdentity

# Published sample identifiers only.
DNI = "12345678Z"
TEXT = f"Marta Núñez, DNI {DNI}"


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


# --- Python API -----------------------------------------------------------------------------

CASES: list[tuple[dict[str, Any], str]] = [
    ({"detectors": ["es_dnii"]}, "unknown detector name(s): es_dnii"),
    ({"detectors": "es_dnii"}, "unknown detector name(s): es_dnii"),
    ({"exclude": ["es_dnii"]}, "unknown detector name(s) in exclude: es_dnii"),
    ({"regions": ["xx"]}, "unknown region code(s): xx"),
    ({"regions": "es,intl"}, "unknown region code(s): es,intl"),
    ({"prefer": ["zz"]}, "unknown region code(s) or detector name(s) in prefer: zz"),
    (
        {"detectors": ["zz_b", "es_dni", "aa_a", "us_phone"]},
        "unknown detector name(s): aa_a, zz_b",
    ),
    ({"regions": ["xx", "es", "es,intl"]}, "unknown region code(s): es,intl, xx"),
    (
        {"detectors": ["es_dnii"], "regions": ["xx"], "exclude": ["nope"], "prefer": ["zz"]},
        "unknown detector name(s): es_dnii; unknown detector name(s) in exclude: nope; "
        "unknown region code(s): xx; "
        "unknown region code(s) or detector name(s) in prefer: zz",
    ),
]


@pytest.mark.parametrize(("kwargs", "message"), CASES)
def test_scrubber_rejects_unknown_entries(kwargs: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError) as exc:
        Scrubber(**kwargs)
    assert str(exc.value) == message


@pytest.mark.parametrize(("kwargs", "message"), CASES)
def test_transcript_redactor_rejects_unknown_entries(kwargs: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError) as exc:
        TranscriptRedactor(**kwargs)
    assert str(exc.value) == message


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"names": ["es_dnii"]}, "unknown detector name(s): es_dnii"),
        ({"exclude": ["es_dnii"]}, "unknown detector name(s) in exclude: es_dnii"),
        ({"regions": ["xx"]}, "unknown region code(s): xx"),
        ({"regions": "es,intl"}, "unknown region code(s): es,intl"),
    ],
)
def test_get_detectors_rejects_unknown_entries(kwargs: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError) as exc:
        get_detectors(**kwargs)
    assert str(exc.value) == message


def test_message_does_not_hold_the_input() -> None:
    with pytest.raises(ValueError) as exc:
        TranscriptRedactor(names=["Marta Núñez"], detectors=["es_dnii"])
    assert "Marta" not in str(exc.value)


def test_known_entries_are_case_insensitive() -> None:
    s = Scrubber(detectors=["ES_DNI"], exclude=["US_PHONE"], prefer=["ES"])
    assert s.clean(TEXT) == "Marta Núñez, DNI {{ES_DNI}}"
    assert Scrubber(regions=["ES", "Intl"]).clean(TEXT) == "Marta Núñez, DNI {{ES_DNI}}"
    assert [d.name for d in get_detectors(names=["Es_Dni"])] == ["es_dni"]
    out = TranscriptRedactor(detectors=["ES_DNI"], secrets=False).redact_text(f"DNI {DNI}\n")
    assert out.text == "DNI {{ES_DNI_1}}\n"


def test_exclude_of_known_name_not_enabled_is_fine() -> None:
    s = Scrubber(exclude=["us_phone"])
    assert s.clean(TEXT) == "Marta Núñez, DNI {{ES_DNI}}"
    s = Scrubber(regions=["es"], exclude=["us_ssn"])
    assert {d.region for d in s._detectors} == {"es"}
    TranscriptRedactor(exclude=["us_phone"])


def test_secrets_region_and_opt_in_names_are_known() -> None:
    assert [d.name for d in Scrubber(detectors=["us_phone"])._detectors] == ["us_phone"]
    assert {d.region for d in Scrubber(detectors=list(SECRET_DETECTORS))._detectors} == {"secrets"}
    Scrubber(prefer=["secrets", "us_phone"])
    Scrubber(exclude=["secrets_anthropic_key"])


def test_empty_detector_list_stays_valid() -> None:
    assert Scrubber(detectors=[])._detectors == []
    assert Scrubber(detectors=[], regions=["es"])._detectors == []
    Scrubber(exclude=[], prefer=[])
    TranscriptRedactor(detectors=[], exclude=[], prefer=[], secrets=False)


SECRETS_HINT = (
    "no detectors selected; the secrets detectors are opt-in, name them with detectors=[...]"
)
ES_DEFAULTS = [d.name for d in get_detectors(regions=["es"])]

EMPTY: list[tuple[dict[str, Any], str]] = [
    ({"regions": ["secrets"]}, SECRETS_HINT),
    ({"regions": "SECRETS"}, SECRETS_HINT),
    ({"regions": []}, "no detectors selected"),
    ({"regions": ["es"], "exclude": ES_DEFAULTS}, "no detectors selected"),
    ({"detectors": ["es_dni"], "exclude": ["es_dni"]}, "no detectors selected"),
]


@pytest.mark.parametrize(("kwargs", "message"), EMPTY)
def test_scrubber_rejects_an_empty_selection(kwargs: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError) as exc:
        Scrubber(**kwargs)
    assert str(exc.value) == message


def test_scrubber_without_selection_may_be_empty() -> None:
    every = list(get_registry())
    assert Scrubber(exclude=every)._detectors == []


def test_transcript_redactor_empty_selection() -> None:
    # The secrets detectors join the selection unless secrets=False.
    TranscriptRedactor(regions=["secrets"])
    TranscriptRedactor(regions=["es"], exclude=ES_DEFAULTS)
    TranscriptRedactor(regions=["es"], secrets=False)
    with pytest.raises(ValueError) as exc:
        TranscriptRedactor(regions=["secrets"], secrets=False)
    assert str(exc.value) == SECRETS_HINT
    with pytest.raises(ValueError) as exc:
        TranscriptRedactor(regions=["es"], exclude=ES_DEFAULTS, secrets=False)
    assert str(exc.value) == "no detectors selected"
    with pytest.raises(ValueError) as exc:
        TranscriptRedactor(detectors=["es_dni"], exclude=["es_dni"], secrets=False)
    assert str(exc.value) == "no detectors selected"
    TranscriptRedactor(exclude=list(get_registry()))


# --- CLI ------------------------------------------------------------------------------------

FLAGS: list[tuple[list[str], str]] = [
    (["--detectors", "es_dnii"], "unknown detector name(s): es_dnii"),
    (["--exclude", "es_dnii"], "unknown detector name(s) in exclude: es_dnii"),
    (["--regions", "xx"], "unknown region code(s): xx"),
    (["--prefer", "zz"], "unknown region code(s) or detector name(s) in prefer: zz"),
    (["--detectors", "es_dni,ZZ_B,aa_a"], "unknown detector name(s): aa_a, ZZ_B"),
]
EMPTY_FLAGS: list[tuple[list[str], str]] = [
    (["--regions", "secrets"], SECRETS_HINT),
    (["--detectors", "es_dni", "--exclude", "es_dni"], "no detectors selected"),
]


@pytest.mark.parametrize("command", ["scrub", "scan"])
@pytest.mark.parametrize(("flags", "message"), FLAGS + EMPTY_FLAGS)
def test_cli_rejects_unknown_entries(
    cli: Any, tmp_path: Path, command: str, flags: list[str], message: str
) -> None:
    args = [command, *flags]
    if command == "scrub":
        args += ["-o", str(tmp_path / "out.txt"), "--map", str(tmp_path / "map.json")]
    r = cli(args, TEXT.encode())
    assert r.code == 2
    assert r.err == f"piigex: {message}\n"
    assert r.out == b""
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(("flags", "message"), FLAGS)
def test_cli_transcript_rejects_unknown_entries(
    cli: Any, tmp_path: Path, flags: list[str], message: str
) -> None:
    src = tmp_path / "chat.txt"
    src.write_bytes(TEXT.encode())
    out, mp = tmp_path / "out.txt", tmp_path / "map.json"
    r = cli(["transcript", str(src), "-o", str(out), "--map", str(mp), *flags])
    assert r.code == 2
    assert r.err == f"piigex: {message}\n"
    assert r.out == b""
    assert sorted(p.name for p in tmp_path.iterdir()) == ["chat.txt"]


def test_cli_transcript_stdin_unknown_entry_prints_nothing(cli: Any) -> None:
    r = cli(["transcript", "-", "--detectors", "es_dnii"], TEXT.encode())
    assert (r.code, r.out) == (2, b"")
    assert r.err == "piigex: unknown detector name(s): es_dnii\n"


@pytest.mark.parametrize("command", ["scrub", "scan"])
def test_cli_known_entries_still_work(cli: Any, command: str) -> None:
    r = cli([command, "--regions", "ES", "--exclude", "US_PHONE", "--prefer", "es"], TEXT.encode())
    assert r.code == 0
    assert b"es_dni" in r.out or b"{{ES_DNI}}" in r.out


def test_cli_transcript_secrets_region_needs_secrets(cli: Any, tmp_path: Path) -> None:
    src = tmp_path / "chat.txt"
    src.write_bytes(TEXT.encode())
    r = cli(["transcript", str(src), "--regions", "secrets"])
    assert r.code == 0 and r.out.decode() == TEXT
    r = cli(["transcript", str(src), "--regions", "secrets", "--no-secrets"])
    assert (r.code, r.out) == (2, b"")
    assert r.err == f"piigex: {SECRETS_HINT}\n"
    flags = ["--detectors", "es_dni", "--exclude", "es_dni", "--no-secrets"]
    r = cli(["transcript", str(src), *flags])
    assert (r.code, r.out, r.err) == (2, b"", "piigex: no detectors selected\n")
    r = cli(["transcript", str(src), "--regions", "es", "--no-secrets"])
    assert r.code == 0 and "{{ES_DNI_1}}" in r.out.decode()


@pytest.mark.parametrize("command", ["scrub", "scan"])
@pytest.mark.parametrize(
    "flags",
    [
        ["--detectors", "es_dni,"],
        ["--detectors", ",es_dni, ,"],
        ["--regions", "es,,intl", "--exclude", "us_phone,"],
        ["--regions", "es", "--prefer", ",es"],
    ],
)
def test_cli_drops_empty_entries(cli: Any, command: str, flags: list[str]) -> None:
    r = cli([command, *flags], TEXT.encode())
    assert r.code == 0, r.err
    assert b"es_dni" in r.out or b"{{ES_DNI}}" in r.out


def test_cli_only_commas_is_the_default_set(cli: Any) -> None:
    r = cli(["scrub", "--detectors", ","], TEXT.encode())
    assert (r.code, r.out) == (0, b"Marta N\xc3\xba\xc3\xb1ez, DNI {{ES_DNI}}")


def test_python_api_still_rejects_an_empty_entry() -> None:
    with pytest.raises(ValueError) as exc:
        Scrubber(detectors=["es_dni", ""])
    assert str(exc.value) == "unknown detector name(s): ''"
