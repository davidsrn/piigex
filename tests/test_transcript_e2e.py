from __future__ import annotations

import io
import json
import re
import sys
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from piigex.cli import main
from piigex.transcript import capture
from piigex.transcript.capture import SelfIdentity
from piigex.transcript.redactor import TranscriptRedactor, TranscriptResult, dump_map, restore

# End-to-end runs over two realistic transcripts. Every person, account, host and
# identifier in the fixtures is fictional; the API keys use the fake formats from
# tests/test_secrets.py.

FIXTURES = Path(__file__).parent / "fixtures" / "transcripts"
TOKEN = re.compile(r"\{\{[A-Z][A-Z0-9_]*_\d+\}\}")

IBAN = "ES9121000418450200051332"
IBAN_SPACED = "ES91 2100 0418 4502 0005 1332"
DNI = "12345678Z"
ANTHROPIC = "sk-ant-api03-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8_-Qr9"
OPENAI = "sk-proj-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0"
ADDRESS = ["Calle del Olmo 12", "28012 Madrid"]

# Keys whose string values carry no redactable content and must come back unchanged.
PRESERVED_KEYS = frozenset(
    {
        "uuid",
        "parentUuid",
        "leafUuid",
        "sessionId",
        "requestId",
        "signature",
        "data",
        "type",
        "role",
        "timestamp",
        "id",
        "tool_use_id",
        "media_type",
        "model",
        "version",
        "gitBranch",
        "stop_reason",
        "name",
    }
)
OPAQUE_KEYS = frozenset({"signature", "data"})


@dataclass(frozen=True)
class Case:
    fixture: str
    names: tuple[str, ...]
    # canonical value (the first written form) -> every written form in the fixture
    forms: dict[str, frozenset[str]]
    persons: frozenset[str]

    @property
    def path(self) -> Path:
        return FIXTURES / self.fixture

    @property
    def sensitive(self) -> list[str]:
        return sorted({f for fs in self.forms.values() for f in fs} | self.persons_words())

    def persons_words(self) -> set[str]:
        return {w for p in self.persons for w in p.split()}


def _forms(**groups: list[str]) -> dict[str, frozenset[str]]:
    return {v[0]: frozenset(v) for v in groups.values()}


CLAUDE_CODE = Case(
    fixture="e2e_claude_code.jsonl",
    names=("Bob Lane",),
    forms=_forms(
        marta=["Marta Núñez", "Marta", "Núñez"],
        mnunez=["mnunez"],
        ana_gil=["Ana Gil"],
        ana_ruiz=["Ana Ruiz"],
        bob=["Bob Lane", "Bob"],
        blane=["blane"],
        host=["workbox"],
        iban=[IBAN_SPACED, IBAN],
        dni=[DNI],
        key=[ANTHROPIC],
        email_gil=["ana.gil@example.org"],
        email_marta=["marta.nunez@example.com"],
        email_ruiz=["ana.ruiz@example.net"],
    ),
    persons=frozenset({"Marta Núñez", "Ana Gil", "Ana Ruiz", "Bob Lane"}),
)

CHAT = Case(
    fixture="e2e_chat.md",
    names=("Bob Lane",),
    forms=_forms(
        jo=["Jo Park", "Jo"],
        marta=["Marta Núñez", "Marta", "Núñez"],
        mnunez=["mnunez"],
        bob=["Bob Lane", "Bob"],
        ana_ruiz=["Ana Ruiz"],
        host=["workbox"],
        iban=[IBAN_SPACED, IBAN],
        dni=[DNI],
        key=[OPENAI],
        email_jo=["jo.park@example.org"],
        email_ruiz=["ana.ruiz@example.net"],
    ),
    persons=frozenset({"Jo Park", "Marta Núñez", "Bob Lane", "Ana Ruiz"}),
)

CASES = [CLAUDE_CODE, CHAT]
IDS = [c.fixture for c in CASES]


# --- harness -------------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def no_real_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom() -> SelfIdentity:
        raise AssertionError("tests must never read the real identity")

    monkeypatch.setattr(capture, "read_self_identity", boom)


class Run:
    def __init__(self, code: int, out: bytes, err: str) -> None:
        self.code = code
        self.out = out
        self.err = err


@pytest.fixture()
def cli(monkeypatch: pytest.MonkeyPatch) -> Any:
    def run(args: list[str]) -> Run:
        out = io.BytesIO()
        stdout = io.TextIOWrapper(out, encoding="utf-8")
        err = io.StringIO()
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b""), encoding="utf-8"))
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


def api(case: Case) -> TranscriptResult:
    return TranscriptRedactor(names=case.names).redact_file(case.path)


@dataclass(frozen=True)
class CliResult:
    out: bytes
    map_bytes: bytes
    report: dict[str, Any]


def run_cli(cli: Any, case: Case, tmp: Path) -> CliResult:
    out = tmp / ("out_" + case.fixture)
    mp = tmp / "map.json"
    args = ["transcript", str(case.path), "-o", str(out), "--map", str(mp), "--report"]
    for name in case.names:
        args += ["--name", name]
    r = cli(args)
    assert r.code == 0, r.err
    report = json.loads(r.err[r.err.index("{") : r.err.rindex("}") + 1])
    return CliResult(out.read_bytes(), mp.read_bytes(), report)


def original(case: Case) -> str:
    return case.path.read_bytes().decode("utf-8")


def fold(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text)
    return "".join(c for c in decomposed if not unicodedata.combining(c)).casefold()


def strings(node: Any, key: str | None = None) -> Iterator[tuple[str | None, str]]:
    if isinstance(node, dict):
        for k, v in node.items():
            yield None, k
            yield from strings(v, k)
    elif isinstance(node, list):
        for v in node:
            yield from strings(v, key)
    elif isinstance(node, str):
        yield key, node


def searchable(case: Case, text: str) -> str:
    # Every string the reader of the output sees. Blob-shaped values (no whitespace)
    # under opaque keys are left out: a random base64 run can spell "Bob" or "Ana",
    # and blobs are checked byte for byte elsewhere.
    if case.fixture.endswith(".md"):
        return text
    parts = []
    for line in text.splitlines():
        parts += [
            s for k, s in strings(json.loads(line)) if k not in OPAQUE_KEYS or re.search(r"\s", s)
        ]
    return "\n".join(parts)


def leaks(case: Case, text: str) -> list[str]:
    hay = searchable(case, text)
    found = []
    for value in case.sensitive:
        for h, v in ((hay.casefold(), value.casefold()), (fold(hay), fold(value))):
            if re.search(r"(?<![^\W_])" + re.escape(v) + r"(?![^\W_])", h):
                found.append(value)
                break
    return found


def align(orig: str, red: str) -> list[tuple[str, str]]:
    # (token, original form) for every token in `red`, requiring that `red` equals
    # `orig` with only those spans replaced.
    pieces = TOKEN.split(red)
    tokens = TOKEN.findall(red)
    pattern = "(.+?)".join(re.escape(p) for p in pieces)
    m = re.fullmatch(pattern, orig, re.DOTALL)
    assert m is not None, "output differs from the input outside the tokens"
    return list(zip(tokens, m.groups(), strict=True))


def aligned(case: Case, text: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for o, r in zip(original(case).split("\n"), text.split("\n"), strict=True):
        pairs += align(o, r)
    return pairs


def canonical_of(case: Case, form: str) -> str:
    hits = [c for c, fs in case.forms.items() if form in fs]
    assert len(hits) == 1, f"unexpected redacted form {form!r}"
    return hits[0]


def token_for(token_map: dict[str, Any], value: str) -> str:
    toks: list[str] = [t for t, e in token_map["tokens"].items() if e["value"] == value]
    assert len(toks) == 1, (value, toks)
    return toks[0]


# --- audit and leaks -----------------------------------------------------------------------


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_api_audit_has_no_failures(case: Case) -> None:
    report = api(case).report
    assert report["audit"]["failures"] == 0
    assert report["audit"]["failure_kinds"] == {}
    assert report["unparsed_lines"] == 0


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_cli_audit_has_no_failures(cli: Any, case: Case, tmp_path: Path) -> None:
    res = run_cli(cli, case, tmp_path)
    assert res.report["audit"]["failures"] == 0
    assert res.report["encoding"] == "utf-8"


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_fixture_holds_every_sensitive_value(case: Case) -> None:
    assert leaks(case, original(case)) == case.sensitive


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_api_output_has_no_raw_value(case: Case) -> None:
    assert leaks(case, api(case).text) == []


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_cli_output_has_no_raw_value(cli: Any, case: Case, tmp_path: Path) -> None:
    res = run_cli(cli, case, tmp_path)
    assert leaks(case, res.out.decode("utf-8")) == []


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_postal_address_is_kept_as_documented(case: Case) -> None:
    # Street names and postcodes are free text, not structured identifiers, and
    # docs/transcript.md lists them under "What is not redacted". If a detector
    # starts redacting them, update that section and this test.
    text = api(case).text
    present = [a for a in ADDRESS if a in original(case)]
    assert present and all(a in text for a in present)


# --- structure -----------------------------------------------------------------------------


def same_shape(a: Any, b: Any, key: str | None = None) -> None:
    assert type(a) is type(b), key
    if isinstance(a, dict):
        assert list(a) == list(b)
        for k in a:
            same_shape(a[k], b[k], k)
    elif isinstance(a, list):
        assert len(a) == len(b), key
        for x, y in zip(a, b, strict=True):
            same_shape(x, y, key)
    elif isinstance(a, str):
        if key in PRESERVED_KEYS:
            assert a == b, key
    else:
        assert a == b, key


def test_claude_code_structure_is_unchanged() -> None:
    src = original(CLAUDE_CODE)
    out = api(CLAUDE_CODE).text
    src_lines = src.splitlines()
    out_lines = out.splitlines()
    assert len(out_lines) == len(src_lines) == 31
    assert out.endswith("\n")
    roles = []
    for s, o in zip(src_lines, out_lines, strict=True):
        a, b = json.loads(s), json.loads(o)
        same_shape(a, b)
        roles.append((b["type"], b.get("message", {}).get("role")))
        for k, v in strings(a):
            if k in PRESERVED_KEYS:
                assert json.dumps(v, ensure_ascii=False) in o, k
    assert roles == [
        (json.loads(s)["type"], json.loads(s).get("message", {}).get("role")) for s in src_lines
    ]
    assert roles.count(("assistant", "assistant")) == 13


def test_claude_code_opaque_blobs_are_byte_identical() -> None:
    out = api(CLAUDE_CODE).text
    blobs = [
        v
        for line in original(CLAUDE_CODE).splitlines()
        for k, v in strings(json.loads(line))
        if k in OPAQUE_KEYS
    ]
    assert len(blobs) == 5
    for blob in blobs:
        assert f'"{blob}"' in out


LABEL = re.compile(r"\[(\d\d:\d\d)\] ([^:\n]+): ")


def test_chat_structure_and_speaker_order() -> None:
    src = original(CHAT)
    out = api(CHAT).text
    assert out.count("\n") == src.count("\n")
    src_labels = [LABEL.match(line) for line in src.split("\n")]
    out_labels = [LABEL.match(line) for line in out.split("\n")]
    assert [m is None for m in src_labels] == [m is None for m in out_labels]
    pairs = [
        (a.groups(), b.groups()) for a, b in zip(src_labels, out_labels, strict=True) if a and b
    ]
    assert len(pairs) == 23
    assert all(a[0] == b[0] for a, b in pairs)
    speaker = {a[1]: b[1] for a, b in pairs}
    assert set(speaker) == {"Jo Park", "Marta Núñez"}
    assert all(TOKEN.fullmatch(t) for t in speaker.values())
    assert len(set(speaker.values())) == 2
    assert [b[1] for _, b in pairs] == [speaker[a[1]] for a, _ in pairs]


# --- token consistency ---------------------------------------------------------------------


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_every_token_stands_for_one_value(case: Case) -> None:
    result = api(case)
    tokens = result.token_map["tokens"]
    persons = {e["value"] for e in tokens.values() if e["kind"] == "person"}
    assert persons == case.persons
    assert [e["kind"] for e in tokens.values()].count("person") == len(case.persons)
    assert {e["value"] for e in tokens.values()} == set(case.forms)
    assert len(tokens) == len(case.forms)
    seen: dict[str, set[str]] = {}
    for tok, form in aligned(case, result.text):
        assert tokens[tok]["value"] == canonical_of(case, form), (tok, form)
        seen.setdefault(tokens[tok]["value"], set()).add(form)
    assert {k: frozenset(v) for k, v in seen.items()} == case.forms


def test_claude_code_people_and_accounts_keep_own_tokens() -> None:
    result = api(CLAUDE_CODE)
    m = result.token_map
    marta = token_for(m, "Marta Núñez")
    mnunez = token_for(m, "mnunez")
    blane = token_for(m, "blane")
    assert m["tokens"][mnunez]["person"] == marta
    assert m["tokens"][blane]["person"] == token_for(m, "Bob Lane")
    first = json.loads(result.text.splitlines()[1])
    assert first["message"]["content"].startswith(f"Hi, my name is {marta}.")
    assert first["cwd"] == f"C:\\Users\\{mnunez}\\projects\\ledger"
    assert f"C--Users-{mnunez}-projects-ledger" in result.text
    assert f"/Users/{blane}/ledger" in result.text
    assert f"Author: {token_for(m, 'Ana Gil')} <{token_for(m, 'ana.gil@example.org')}>" in (
        result.text.replace("\\n", "\n")
    )
    assert f"\n{token_for(m, 'Ana Ruiz')}" in result.text.replace("\\n", "\n")
    assert f"{mnunez}@{token_for(m, 'workbox')}:~/ledger$" in result.text


def test_chat_speakers_keep_distinct_tokens() -> None:
    result = api(CHAT)
    m = result.token_map
    jo = token_for(m, "Jo Park")
    marta = token_for(m, "Marta Núñez")
    assert jo != marta
    assert f"Hi {jo}. Almost." in result.text
    assert f"Thanks {marta}. Who" in result.text
    assert f"Author: {jo} <{token_for(m, 'jo.park@example.org')}>" in result.text
    assert f"{token_for(m, 'mnunez')}@{token_for(m, 'workbox')}:~/ledger$" in result.text
    assert f"Kind regards,\n{token_for(m, 'Ana Ruiz')}\n" in result.text


# --- restore -------------------------------------------------------------------------------


@pytest.mark.parametrize(("case", "key"), [(CLAUDE_CODE, ANTHROPIC), (CHAT, OPENAI)], ids=IDS)
def test_restore_sample_reply(case: Case, key: str) -> None:
    m = api(case).token_map
    reply = (
        f"{token_for(m, 'Marta Núñez')}, the invoice for {token_for(m, 'Ana Ruiz')} "
        f"goes to {token_for(m, IBAN_SPACED)} (DNI {token_for(m, DNI)}). "
        f"{token_for(m, 'Bob Lane')} must rotate {token_for(m, key)}. {{{{PERSON_99}}}}"
    )
    back = restore(reply, m)
    assert back == (
        f"Marta Núñez, the invoice for Ana Ruiz goes to {IBAN_SPACED} (DNI {DNI}). "
        f"Bob Lane must rotate {key}. {{{{PERSON_99}}}}"
    )
    assert (back.restored, back.unknown) == (6, 1)


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_restore_whole_file(case: Case) -> None:
    # A token restores to its first written form, so the file comes back byte for byte
    # except where the input used another form of the same value ("Marta" for
    # "Marta Núñez", the compact IBAN): there it holds the canonical value.
    result = api(case)
    src = original(case)
    expected_lines = []
    for o, r in zip(src.split("\n"), result.text.split("\n"), strict=True):
        pairs = align(o, r)
        pieces = TOKEN.split(r)
        line = pieces[0]
        for (_, form), piece in zip(pairs, pieces[1:], strict=True):
            line += canonical_of(case, form) + piece
        expected_lines.append(line)
    back = restore(result.text, result.token_map)
    assert back == "\n".join(expected_lines)
    assert (back.restored, back.unknown) == (len(TOKEN.findall(result.text)), 0)
    for value in (DNI, *(v for v in case.forms if "@" in v or v.startswith("sk-"))):
        assert back.count(value) == src.count(value) > 0, value


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_cli_restore_matches_api(cli: Any, case: Case, tmp_path: Path) -> None:
    res = run_cli(cli, case, tmp_path)
    result = api(case)
    assert res.out == result.to_bytes()
    assert res.map_bytes == dump_map(result.token_map).encode("utf-8")
    back = tmp_path / "back.txt"
    out = tmp_path / ("out_" + case.fixture)
    r = cli(["restore", str(out), "--map", str(tmp_path / "map.json"), "-o", str(back)])
    assert r.code == 0, r.err
    assert back.read_bytes() == restore(result.text, result.token_map).encode("utf-8")


# --- determinism ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_api_runs_are_deterministic(case: Case) -> None:
    a, b = api(case), api(case)
    assert a.to_bytes() == b.to_bytes()
    assert a.map_json() == b.map_json()


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_cli_runs_are_deterministic(cli: Any, case: Case, tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    a = run_cli(cli, case, tmp_path / "a")
    b = run_cli(cli, case, tmp_path / "b")
    assert a.out == b.out
    assert a.map_bytes == b.map_bytes
