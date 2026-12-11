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

SECRET_NAMES = ", ".join(n for n, d in get_registry().items() if d.region == "secrets")
IL_API = "region(s) with only opt-in detectors: 'il' (il_idnr); name them with detectors=[...]"
IL_CLI = "region(s) with only opt-in detectors: 'il' (il_idnr); name them with --detectors ..."
SECRETS_API = (
    f"region(s) with only opt-in detectors: 'secrets' ({SECRET_NAMES}); "
    "name them with detectors=[...]"
)
SECRETS_CLI = SECRETS_API.replace("detectors=[...]", "--detectors ...")
CONFLICT_API = "regions entry 'secrets' conflicts with secrets=False"
CONFLICT_CLI = "--regions secrets conflicts with --no-secrets"

CASES: list[tuple[dict[str, Any], str]] = [
    ({"detectors": ["es_dnii"]}, "unknown detector name(s): 'es_dnii'"),
    ({"detectors": "es_dnii"}, "unknown detector name(s): 'es_dnii'"),
    ({"exclude": ["es_dnii"]}, "unknown detector name(s) in exclude: 'es_dnii'"),
    ({"regions": ["xx"]}, "unknown region code(s): 'xx'"),
    ({"regions": "es,intl"}, "unknown region code(s): 'es,intl'"),
    ({"prefer": ["zz"]}, "unknown region code(s) or detector name(s) in prefer: 'zz'"),
    ({"detectors": [" es_dni"]}, "unknown detector name(s): ' es_dni'"),
    ({"detectors": ["es_dni\nx"]}, "unknown detector name(s): 'es_dni\\nx'"),
    ({"detectors": ["es_dni", ""]}, "unknown detector name(s): ''"),
    (
        {"detectors": ["zz_b", "es_dni", "aa_a", "us_phone", "ZZ_B"]},
        "unknown detector name(s): 'aa_a', 'zz_b'",
    ),
    ({"regions": ["ZZ", "zz"]}, "unknown region code(s): 'ZZ'"),
    ({"regions": ["xx", "il"]}, f"unknown region code(s): 'xx'; {IL_API}"),
    ({"regions": ["il", "xx"]}, f"unknown region code(s): 'xx'; {IL_API}"),
    ({"regions": ["xx", "es", "es,intl"]}, "unknown region code(s): 'es,intl', 'xx'"),
    (
        {"detectors": ["es_dnii"], "regions": ["xx"], "exclude": ["nope"], "prefer": ["zz"]},
        "unknown detector name(s): 'es_dnii'; unknown detector name(s) in exclude: 'nope'; "
        "unknown region code(s): 'xx'; "
        "unknown region code(s) or detector name(s) in prefer: 'zz'",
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
        ({"names": ["es_dnii"]}, "unknown detector name(s): 'es_dnii'"),
        ({"exclude": ["es_dnii"]}, "unknown detector name(s) in exclude: 'es_dnii'"),
        ({"regions": ["xx"]}, "unknown region code(s): 'xx'"),
        ({"regions": "es,intl"}, "unknown region code(s): 'es,intl'"),
        (
            {"min_feasibility": "mediumm"},
            "unknown min_feasibility 'mediumm': use 'high', 'medium' or 'low'",
        ),
    ],
)
def test_get_detectors_rejects_unknown_entries(kwargs: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError) as exc:
        get_detectors(**kwargs)
    assert str(exc.value) == message


def test_non_str_min_feasibility_is_a_type_error() -> None:
    with pytest.raises(TypeError) as exc:
        get_detectors(min_feasibility=["high"])  # type: ignore[arg-type]
    assert str(exc.value) == "min_feasibility must be str, not list"
    with pytest.raises(TypeError, match="min_feasibility must be str, not NoneType"):
        Scrubber(min_feasibility=None)  # type: ignore[arg-type]


def test_scrubber_rejects_unknown_min_feasibility() -> None:
    with pytest.raises(ValueError, match="unknown min_feasibility 'mediumm'"):
        Scrubber(min_feasibility="mediumm")
    assert (
        Scrubber(min_feasibility="HIGH")._detectors == Scrubber(min_feasibility="high")._detectors
    )


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"detectors": [None]}, "detectors entries must be str, not NoneType"),
        ({"exclude": ["es_dni", 3]}, "exclude entries must be str, not int"),
        ({"regions": [b"es"]}, "regions entries must be str, not bytes"),
        ({"prefer": [None]}, "prefer entries must be str, not NoneType"),
    ],
)
def test_non_str_entries_raise_type_error(kwargs: dict[str, Any], message: str) -> None:
    with pytest.raises(TypeError) as exc:
        Scrubber(**kwargs)
    assert str(exc.value) == message
    with pytest.raises(TypeError) as exc:
        TranscriptRedactor(**kwargs)
    assert str(exc.value) == message


def test_generators_are_read_once() -> None:
    s = Scrubber(
        detectors=(n for n in ["es_dni", "intl_iban"]),  # type: ignore[arg-type]
        exclude=(n for n in ["intl_iban"]),  # type: ignore[arg-type]
        prefer=(p for p in ["es"]),  # type: ignore[arg-type]
    )
    assert [d.name for d in s._detectors] == ["es_dni"]
    assert s.clean(TEXT) == "Marta Núñez, DNI {{ES_DNI}}"
    r = TranscriptRedactor(regions=(r for r in ["es"]), secrets=False)  # type: ignore[arg-type]
    assert r.redact_text(f"DNI {DNI}\n").text == "DNI {{ES_DNI_1}}\n"
    assert r.redact_text(f"DNI {DNI}\n").text == "DNI {{ES_DNI_1}}\n"


def test_message_does_not_hold_the_input() -> None:
    with pytest.raises(ValueError) as exc:
        TranscriptRedactor(names=["Marta Núñez"], detectors=["es_dnii"])
    assert "Marta" not in str(exc.value)


def test_known_entries_are_case_insensitive() -> None:
    s = Scrubber(detectors=["ES_DNI"], exclude=["US_PHONE"], prefer=["ES"])
    assert s.clean(TEXT) == "Marta Núñez, DNI {{ES_DNI}}"
    assert Scrubber(regions=["ES", "Intl"]).clean(TEXT) == "Marta Núñez, DNI {{ES_DNI}}"
    assert [d.name for d in get_detectors(names=["Es_Dni"])] == ["es_dni"]
    s = Scrubber(detectors=["es_dni", "es_nie"], exclude=["ES_DNI", "intl_iban"])
    assert [d.name for d in s._detectors] == ["es_nie"]
    out = TranscriptRedactor(detectors=["ES_DNI"], secrets=False).redact_text(f"DNI {DNI}\n")
    assert out.text == "DNI {{ES_DNI_1}}\n"


def test_single_str_is_one_entry() -> None:
    assert [d.name for d in Scrubber(detectors="es_dni")._detectors] == ["es_dni"]  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="unknown detector name"):
        Scrubber(detectors="dni")  # type: ignore[arg-type]
    names = [d.name for d in Scrubber(exclude="es_dni")._detectors]  # type: ignore[arg-type]
    assert "es_dni" not in names and "es_nie" in names


def test_exclude_of_known_name_not_enabled_is_fine() -> None:
    s = Scrubber(exclude=["us_phone"])
    assert s.clean(TEXT) == "Marta Núñez, DNI {{ES_DNI}}"
    s = Scrubber(regions=["es"], exclude=["us_ssn"])
    assert {d.region for d in s._detectors} == {"es"}
    TranscriptRedactor(exclude=["us_phone"])


def test_opt_in_names_are_known() -> None:
    assert [d.name for d in Scrubber(detectors=["us_phone"])._detectors] == ["us_phone"]
    assert [d.name for d in Scrubber(detectors=["il_idnr"])._detectors] == ["il_idnr"]
    assert {d.region for d in Scrubber(detectors=list(SECRET_DETECTORS))._detectors} == {"secrets"}
    Scrubber(prefer=["secrets", "il", "us_phone"])
    Scrubber(exclude=["secrets_anthropic_key", "il_idnr"])


def test_empty_detector_list_stays_valid() -> None:
    assert Scrubber(detectors=[])._detectors == []
    assert Scrubber(detectors=[], regions=["es"])._detectors == []
    assert Scrubber(detectors=[], regions=["il"])._detectors == []
    Scrubber(exclude=[], prefer=[])
    TranscriptRedactor(detectors=[], exclude=[], prefer=[], secrets=False)


ES_DEFAULTS = [d.name for d in get_detectors(regions=["es"])]

EMPTY: list[tuple[dict[str, Any], str]] = [
    ({"regions": ["il"]}, IL_API),
    ({"regions": ["es", "il"]}, IL_API),
    ({"regions": "IL"}, IL_API.replace("'il'", "'IL'")),
    ({"regions": ["IL", "il"]}, IL_API.replace("'il'", "'IL'")),
    ({"regions": ["secrets"]}, SECRETS_API),
    ({"regions": ["es", "secrets"]}, SECRETS_API),
    (
        {"regions": ["secrets", "es", "il"]},
        f"region(s) with only opt-in detectors: 'il' (il_idnr), 'secrets' ({SECRET_NAMES}); "
        "name them with detectors=[...]",
    ),
    ({"regions": ["es", "il"], "exclude": ["il_idnr"]}, IL_API),
    ({"regions": []}, "no detectors selected"),
    ({"regions": ["es"], "exclude": ES_DEFAULTS}, "no detectors selected"),
    ({"detectors": ["es_dni"], "exclude": ["es_dni"]}, "no detectors selected"),
]


@pytest.mark.parametrize(("kwargs", "message"), EMPTY)
def test_scrubber_rejects_a_selection_that_selects_less(
    kwargs: dict[str, Any], message: str
) -> None:
    with pytest.raises(ValueError) as exc:
        Scrubber(**kwargs)
    assert str(exc.value) == message


def test_opt_in_region_named_with_its_detectors_is_fine() -> None:
    # regions has no effect next to detectors, as before.
    s = Scrubber(detectors=["es_dni", "il_idnr"], regions=["il"])
    assert [d.name for d in s._detectors] == ["es_dni", "il_idnr"]


def test_scrubber_without_selection_may_be_empty() -> None:
    every = list(get_registry())
    assert Scrubber(exclude=every)._detectors == []


def test_transcript_redactor_selection_that_selects_less() -> None:
    # The secrets region counts as selected while the secrets detectors are on.
    TranscriptRedactor(regions=["secrets"])
    TranscriptRedactor(regions=["es", "secrets"])
    TranscriptRedactor(regions=["es"], exclude=ES_DEFAULTS)
    TranscriptRedactor(regions=["es"], secrets=False)
    TranscriptRedactor(exclude=list(get_registry()))
    cases: list[tuple[dict[str, Any], str]] = [
        ({"regions": ["il"]}, IL_API),
        ({"regions": ["es", "il"], "secrets": False}, IL_API),
        ({"regions": ["secrets"], "secrets": False}, CONFLICT_API),
        (
            {"regions": ["es", "SECRETS"], "secrets": False},
            "regions entry 'SECRETS' conflicts with secrets=False",
        ),
        ({"regions": ["secrets", "il"], "secrets": False}, f"{CONFLICT_API}; {IL_API}"),
        (
            {"regions": ["xx", "secrets", "il"], "secrets": False},
            f"unknown region code(s): 'xx'; {CONFLICT_API}; {IL_API}",
        ),
        ({"regions": ["es"], "exclude": ES_DEFAULTS, "secrets": False}, "no detectors selected"),
        (
            {"detectors": ["es_dni"], "exclude": ["es_dni"], "secrets": False},
            "no detectors selected",
        ),
    ]
    for kwargs, message in cases:
        with pytest.raises(ValueError) as exc:
            TranscriptRedactor(**kwargs)
        assert str(exc.value) == message, kwargs


# --- CLI ------------------------------------------------------------------------------------

FLAGS: list[tuple[list[str], str]] = [
    (["--detectors", "es_dnii"], "unknown detector name(s) in --detectors: 'es_dnii'"),
    (["--exclude", "es_dnii"], "unknown detector name(s) in --exclude: 'es_dnii'"),
    (["--regions", "xx"], "unknown region code(s): 'xx'"),
    (["--prefer", "zz"], "unknown region code(s) or detector name(s) in --prefer: 'zz'"),
    (
        ["--detectors", "es_dni,ZZ_B,aa_a"],
        "unknown detector name(s) in --detectors: 'aa_a', 'ZZ_B'",
    ),
    (["--regions", "il"], IL_CLI),
    (["--regions", "xx,il"], f"unknown region code(s): 'xx'; {IL_CLI}"),
    (["--regions", "IL,il"], IL_CLI.replace("'il'", "'IL'")),
    (["--regions", "ZZ,zz"], "unknown region code(s): 'ZZ'"),
]
SCRUB_FLAGS: list[tuple[list[str], str]] = [
    (["--regions", "es,il"], IL_CLI),
    (["--regions", "secrets"], SECRETS_CLI),
    (["--regions", "es,secrets"], SECRETS_CLI),
    (["--detectors", "es_dni", "--exclude", "es_dni"], "no detectors selected"),
]
TRANSCRIPT_FLAGS: list[tuple[list[str], str]] = [
    (["--regions", "es,il", "--no-secrets"], IL_CLI),
    (["--regions", "secrets", "--no-secrets"], CONFLICT_CLI),
    (["--regions", "es,secrets,il", "--no-secrets"], f"{CONFLICT_CLI}; {IL_CLI}"),
    (["--detectors", "es_dni", "--exclude", "es_dni", "--no-secrets"], "no detectors selected"),
]


@pytest.mark.parametrize("command", ["scrub", "scan"])
@pytest.mark.parametrize(("flags", "message"), FLAGS + SCRUB_FLAGS)
def test_cli_rejects_a_bad_selection(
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


@pytest.mark.parametrize(("flags", "message"), FLAGS + TRANSCRIPT_FLAGS)
def test_cli_transcript_rejects_a_bad_selection(
    cli: Any, tmp_path: Path, flags: list[str], message: str
) -> None:
    src = tmp_path / "chat.txt"
    src.write_bytes(TEXT.encode())
    out, mp = tmp_path / "out.txt", tmp_path / "map.json"
    missing = tmp_path / "names.txt"
    r = cli(
        ["transcript", str(src), "-o", str(out), "--map", str(mp), "--names-file", str(missing)]
        + flags
    )
    # The selection is checked first: the missing names file is never opened.
    assert r.code == 2
    assert r.err == f"piigex: {message}\n"
    assert r.out == b""
    assert sorted(p.name for p in tmp_path.iterdir()) == ["chat.txt"]


def test_cli_transcript_stdin_bad_selection_prints_nothing(cli: Any) -> None:
    r = cli(["transcript", "-", "--detectors", "es_dnii"], TEXT.encode())
    assert (r.code, r.out) == (2, b"")
    assert r.err == "piigex: unknown detector name(s) in --detectors: 'es_dnii'\n"


@pytest.mark.parametrize("command", ["scrub", "scan"])
def test_cli_known_entries_still_work(cli: Any, command: str) -> None:
    r = cli([command, "--regions", "ES", "--exclude", "US_PHONE", "--prefer", "es"], TEXT.encode())
    assert r.code == 0
    assert b"es_dni" in r.out or b"{{ES_DNI}}" in r.out


def test_cli_transcript_secrets_region(cli: Any, tmp_path: Path) -> None:
    src = tmp_path / "chat.txt"
    src.write_bytes(TEXT.encode())
    r = cli(["transcript", str(src), "--regions", "secrets"])
    assert r.code == 0 and r.out.decode() == TEXT
    r = cli(["transcript", str(src), "--regions", "es,secrets"])
    assert r.code == 0 and "{{ES_DNI_1}}" in r.out.decode()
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


def test_cli_only_commas_selects_nothing(cli: Any) -> None:
    r = cli(["scrub", "--detectors", ","], TEXT.encode())
    assert (r.code, r.out, r.err) == (2, b"", "piigex: no detectors selected\n")
    r = cli(["scrub", "--detectors", ""], TEXT.encode())
    assert (r.code, r.out) == (0, b"Marta N\xc3\xba\xc3\xb1ez, DNI {{ES_DNI}}")
