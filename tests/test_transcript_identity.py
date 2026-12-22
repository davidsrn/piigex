from __future__ import annotations

import hashlib
import importlib.util
import json
import random
import re
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from _timing import cpu_per_call

from piigex._version import PIIGEX_VERSION
from piigex.transcript import capture, formats
from piigex.transcript.capture import SelfIdentity
from piigex.transcript.redactor import TranscriptRedactor, TranscriptResult, dump_map
from piigex.transcript.registry import Registry
from piigex.transcript.segments import Format, Segment

# Identity anchors (docs/transcript.md, Identity lines). All names below are fictional and the
# addresses use the example domains.

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
NOISE = FIXTURES / "transcript_identity_noise.txt"


@pytest.fixture(autouse=True)
def no_real_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom() -> SelfIdentity:
        raise AssertionError("tests must never read the real identity")

    monkeypatch.setattr(capture, "read_self_identity", boom)


def red(text: str, fmt: Format = "text", **kwargs: Any) -> TranscriptResult:
    return TranscriptRedactor(**kwargs).redact_text(text, format=fmt)


def registered(text: str, fmt: Format = "text", **kwargs: Any) -> list[str]:
    reg = Registry.build(formats.read_segments(text, fmt), **kwargs)
    return sorted(p.name for p in reg.persons)


def rules(text: str, fmt: Format = "text") -> set[str]:
    return {c.rule for c in capture.capture(formats.read_segments(text, fmt)).names}


def map_values(res: TranscriptResult) -> list[str]:
    return sorted(e["value"] for e in res.token_map["tokens"].values() if e["kind"] == "person")


def tool_result(text: str) -> str:
    line = {
        "type": "user",
        "message": {
            "role": "user",
            "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": text}],
        },
    }
    return json.dumps(line, ensure_ascii=False)


# --- identity names ---------------------------------------------------------------------------


def test_identity_name_before_an_email() -> None:
    res = red("Jo Park <jo@example.com>\nJo Park")
    assert res.text == "{{PERSON_1}} <{{EMAIL_1}}>\n{{PERSON_1}}"
    assert "identity" in rules("Jo Park <jo@example.com>")


def test_identity_drops_leading_words_and_reads_tokens() -> None:
    assert red("Please email Ana Ruiz <ar@example.com>").text == (
        "Please email {{PERSON_1}} <{{EMAIL_1}}>"
    )
    assert registered("Contact Ana Ruiz <ar@example.com>") == ["Ana Ruiz"]
    assert registered("Jo Park <{{EMAIL_1}}>") == ["Jo Park"]
    assert registered("Jo Park <jo.park@example.org>") == ["Jo Park"]
    assert registered('"Ruiz, Ana" <ar@example.com>') == ["Ana Ruiz"]


@pytest.mark.parametrize(
    "local", ["noreply", "no-reply", "donotreply", "mailer-daemon", "postmaster", "bounce"]
)
def test_identity_skips_robot_mailboxes(local: str) -> None:
    assert registered(f"Ana Ruiz <{local}@example.com>") == []


def test_reply_line_needs_an_email() -> None:
    res = red("On Mon, 2 Nov 2026, Ana Ruiz <ar@example.com> wrote:")
    assert res.text == "On Mon, 2 Nov 2026, {{PERSON_1}} <{{EMAIL_1}}> wrote:"
    assert registered("On Mon, Nov 2, 2026 at 10:14 AM Ana Ruiz wrote:") == []


# --- shortlog and blame ----------------------------------------------------------------------


def test_shortlog_block() -> None:
    assert red("42\tJo Park\n17\tAnna Kowalska").text == "42\t{{PERSON_1}}\n17\t{{PERSON_2}}"
    assert registered("5\tAna Ruiz\n5\tIon Popescu") == ["Ana Ruiz", "Ion Popescu"]
    assert registered("Ana Ruiz (3):\n      Fix rounding") == ["Ana Ruiz"]
    assert "shortlog" in rules("42\tJo Park\n17\tAnna Kowalska")


def test_shortlog_needs_a_non_increasing_block() -> None:
    assert registered("42\tJo Park") == []
    assert registered("     1\timport os\n     2\tAna Ruiz\n     3\tIon Popescu") == []
    assert registered("Ana Ruiz (3):\nFix rounding") == []


def test_shortlog_scan_matches_a_scan_of_every_line() -> None:
    rnd = random.Random(11)
    parts = ["Ana Ruiz", "Jo Park", " (3):", "(12):", "(", ")", "\n", "\n  ", "  ", "x", ":"]
    for _ in range(3000):
        text = "".join(rnd.choice(parts) for _ in range(rnd.randint(1, 14)))
        seg = Segment(0, text, "conversation", (), False, False)
        got: list[capture.NameCandidate] = []
        capture._shortlog_names(seg, got)
        want = [m.start("v") for m in capture.SHORTLOG_DEFAULT.finditer(text)]
        expected: list[capture.NameCandidate] = []
        for at in want:
            m = capture.SHORTLOG_DEFAULT.match(text, text.rfind("\n", 0, at) + 1)
            assert m is not None
            capture._add_identity(
                expected,
                capture.identity_name(
                    m.group("v"), strict=False, order=capture._order(seg, at), rule="shortlog"
                ),
            )
        assert got == expected, text


@pytest.mark.parametrize(
    "text",
    [
        "3f1c2a9e (Anna Kowalska 2026-10-01 12:00:00 +0200  3) x = 1",
        "3f1c2a9e (Ana Ruiz          2026-10-01 12:00:00 +0200  3) x = 1",
        "^3f1c2a9 src/app.py (Deniz Yılmaz 2026-10-01 12:00:00 +0200 14) y = 2",
    ],
)
def test_blame_line(text: str) -> None:
    res = red(text)
    name = map_values(res)
    assert len(name) == 1
    assert res.text == text.replace(name[0], "{{PERSON_1}}")
    assert "blame" in rules(text)


def test_blame_porcelain() -> None:
    res = red("author Ana Ruiz\nauthor-mail <ana@example.com>")
    assert res.text == "author {{PERSON_1}}\nauthor-mail <{{EMAIL_1}}>"
    assert registered("author Ana Ruiz\nsummary Fix rounding") == []


# --- mail headers ----------------------------------------------------------------------------


def test_mail_headers() -> None:
    assert red("From: Marta Núñez <mn@example.com>").text == "From: {{PERSON_1}} <{{EMAIL_1}}>"
    assert red("From: Ruiz, Ana <ar@example.com>").text == "From: {{PERSON_1}} <{{EMAIL_1}}>"
    assert registered("To: Ana Ruiz <ar@example.com>, Ion Popescu <ip@example.com>") == [
        "Ana Ruiz",
        "Ion Popescu",
    ]
    assert registered("To: Ruiz, Ana <ar@example.com>; Popescu, Ion <ip@example.com>") == [
        "Ana Ruiz",
        "Ion Popescu",
    ]
    assert red('Cc: "Ruiz, Ana" <ar@example.com>').text == 'Cc: "{{PERSON_1}}" <{{EMAIL_1}}>'
    assert "mail_list" in rules("From: Ruiz, Ana <ar@example.com>")
    assert registered("From: Ana Ruiz") == []


# --- header keys -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("owner: Ana Ruiz", "owner: {{PERSON_1}}"),
        ("author: Ana Ruiz", "author: {{PERSON_1}}"),
        ("**Owner:** Ana Ruiz", "**Owner:** {{PERSON_1}}"),
        ("- maintainer: 'Ion Popescu'", "- maintainer: '{{PERSON_1}}'"),
        ('"owner": "Ana Ruiz",', '"owner": "{{PERSON_1}}",'),
        ("owner: Ana Ruiz  # team lead", "owner: {{PERSON_1}}  # team lead"),
        (
            "maintainers:\n  - Ana Ruiz\n  - name: Ion Popescu",
            "maintainers:\n  - {{PERSON_1}}\n  - name: {{PERSON_2}}",
        ),
    ],
)
def test_header_keys(text: str, expected: str) -> None:
    assert red(text).text == expected


def test_header_key_values_are_split_and_never_reordered() -> None:
    assert registered("Author: Ana Ruiz, Ion") == ["Ana Ruiz"]
    assert registered("reviewers: Jo, Ana") == []
    assert registered("owners: Ana Ruiz and Ion Popescu") == ["Ana Ruiz", "Ion Popescu"]
    assert registered("attendees:\n  - Ana Ruiz <ar@example.com>\n  - Jan Nowak") == [
        "Ana Ruiz",
        "Jan Nowak",
    ]


@pytest.mark.parametrize(
    "text",
    [
        "authors:\n  - family-names: Ruiz\n    given-names: Ana",
        "authors:\n  - given-names: Ana\n    family-names: Ruiz\n    orcid: x",
    ],
)
def test_cff_author_pair(text: str) -> None:
    assert registered(text) == ["Ana Ruiz"]


# --- csv -------------------------------------------------------------------------------------


def test_csv_with_header() -> None:
    res = red("name,email\nAna Ruiz,ana@example.com")
    assert res.text == "name,email\n{{PERSON_1}},{{EMAIL_1}}"
    assert "csv" in rules("name,email\nAna Ruiz,ana@example.com")


@pytest.mark.parametrize(
    "text",
    [
        "Ana Ruiz,ana@example.com",
        "Ana Ruiz; ana@example.com",
        "Ana Ruiz\tana@example.com",
        'email,name,city\nana@example.com,"Ruiz, Ana","Austin, Texas"',
        "first name,last name,email\nAna,Ruiz,ana@example.com",
        'name,email,city,state,title\nAna Ruiz,ana@example.com,San Francisco,"Austin, Texas",'
        "Chief Executive",
    ],
)
def test_csv_registers_the_name_column_only(text: str) -> None:
    assert registered(text) == ["Ana Ruiz"]


@pytest.mark.parametrize(
    "text",
    [
        '"Ruiz, Ana",ana@example.com',
        'Ana Ruiz,ana@example.com,San Francisco,"Austin, Texas",Chief Executive',
    ],
)
def test_csv_without_header_reads_two_field_rows_only(text: str) -> None:
    assert registered(text) == []


_CSV_PARTS = [
    "Ana Ruiz",
    "ana@example.com",
    '"ana@example.com"',
    '"x"ana@example.com',
    '""ana@example.com',
    '"  "ana@example.com',
    'ana@example.com"x',
    'ana@example.com""',
    '"email": "ana@example.com"',
    '"email":"ana@example.com"',
    '["ana@example.com"]',
    "name",
    "email",
    " ",
    '"',
    "{",
    "}",
    ":",
    "Jo Park",
]


def test_csv_prefilter_matches_reading_every_line() -> None:
    rnd = random.Random(7)
    seps = [",", ";", "\t", " ", ", ", "\n", ": "]
    for _ in range(3000):
        text = "".join(rnd.choice(_CSV_PARTS) + rnd.choice(seps) for _ in range(rnd.randint(1, 8)))
        seg = Segment(0, text, "conversation", (), False, False)
        fast: list[capture.NameCandidate] = []
        slow: list[capture.NameCandidate] = []
        capture._csv_names(seg, fast)
        capture._csv_run(seg, text, 0, len(text), slow)
        assert fast == slow, text


# --- titles and initials ---------------------------------------------------------------------


def test_title_stays_outside_the_token() -> None:
    res = red("```\nDr Ana Ruiz <ar@example.com>\nDr\n```")
    assert res.text == "```\nDr {{PERSON_1}} <{{EMAIL_1}}>\nDr\n```"
    assert registered("Ana Ruiz, PhD <ar@example.com>") == ["Ana Ruiz"]


INITIAL_FORMS = [
    ("Ana M. Ruiz <ar@example.com>", "{{PERSON_1}} <{{EMAIL_1}}>"),
    ("Ana M.Ruiz <ar@example.com>", "{{PERSON_1}} <{{EMAIL_1}}>"),
    ("Ana M Ruiz <ar@example.com>", "{{PERSON_1}} <{{EMAIL_1}}>"),
    ("From: Ruiz, Ana M. <ar@example.com>", "From: {{PERSON_1}} <{{EMAIL_1}}>"),
]


@pytest.mark.parametrize(("line", "expected"), INITIAL_FORMS)
def test_initials_give_one_token_over_the_written_name(line: str, expected: str) -> None:
    res = red(line + "\nAna Ruiz")
    assert res.text == expected + "\n{{PERSON_1}}"
    assert map_values(res) == ["Ana Ruiz"]
    kept = red(line + "\nAna Ruiz", keep=["Ana Ruiz"])
    assert "{{PERSON_" not in kept.text
    assert registered(line + "\nAna Ruiz", keep=["Ana Ruiz"]) == []


@pytest.mark.parametrize(("line", "expected"), INITIAL_FORMS)
def test_initials_never_become_aliases(line: str, expected: str) -> None:
    res = red(line + "\nSee M. Dupont and Fig. M. 3")
    assert res.text == expected + "\nSee M. Dupont and Fig. M. 3"
    reg = Registry.build(formats.read_segments(line, "text"))
    assert reg.persons
    for p in reg.persons:
        variants = reg._person_aliases(p)[0]
        assert "M." not in variants and "M" not in variants


# --- intro_from ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("This is Marta Núñez from accounting.", "This is {{PERSON_1}} from accounting."),
        ("it’s Marta Núñez from accounting", "it’s {{PERSON_1}} from accounting"),
        ("It's Marta Núñez from accounting", "It's {{PERSON_1}} from accounting"),
    ],
)
def test_intro_from(text: str, expected: str) -> None:
    assert red(text).text == expected


def test_intro_from_is_conversation_only() -> None:
    assert registered("```\nThis is Marta Núñez from accounting.\n```") == []
    assert registered("This is Marta Núñez, from accounting.") == []


# --- parsed JSON -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "obj",
    [
        {"firstName": "Ana", "lastName": "Ruiz"},
        {"first_name": "Ana", "last_name": "Ruiz"},
        {"contact": {"name": "Ana Ruiz"}},
        {"attendees": [{"name": "Ana Ruiz"}]},
        {"name": "Ana Ruiz", "email": "ana@example.com"},
        {"displayName": "Ana Ruiz", "mail": "ana@example.com"},
        {"from": {"name": "Ana Ruiz", "email": "ana@example.com"}},
        {"authors": ["Ana Ruiz"]},
        {"fullName": "Ana Ruiz"},
        {"emailAddress": {"name": "Ana Ruiz", "address": "ana@example.com"}},
    ],
)
def test_parsed_json_names(obj: dict[str, Any]) -> None:
    doc = {"record": obj, "messages": [{"role": "user", "content": "Ana Ruiz called"}]}
    res = red(json.dumps(doc), "json")
    out = json.loads(res.text)
    assert out["messages"][0]["content"] == "{{PERSON_1}} called"
    assert "Ana" not in res.text and "Ruiz" not in res.text
    assert map_values(res) == ["Ana Ruiz"]


@pytest.mark.parametrize(
    "obj",
    [
        {"displayName": "Ana Ruiz"},
        {"from": {"name": "Madrid Barajas"}, "to": {"name": "Penn Station"}},
        {"username": "Ana Ruiz"},
        {"userName": "Ana Ruiz"},
        {"firstName": "Ana"},
        {"type": "tool_use", "name": "Bash", "input": {"command": "ls"}},
        {"displayName": "Material Theme", "publisher": "Equinusocio"},
    ],
)
def test_parsed_json_non_names(obj: dict[str, Any]) -> None:
    assert registered(json.dumps(obj), "json") == []


def test_given_name_alone_behaves_as_before() -> None:
    assert registered(json.dumps({"given_name": "Ana"}), "json") == ["Ana"]


# --- JSON in text ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('{"firstName": "Ana", "lastName": "Ruiz"}', ["Ana Ruiz"]),
        ('{\\"firstName\\": \\"Ana\\", \\"lastName\\": \\"Ruiz\\"}', ["Ana Ruiz"]),
        ("{'first_name': 'Ana', 'last_name': 'Ruiz'}", ["Ana Ruiz"]),
        ('"owner": "Ana Ruiz",', ["Ana Ruiz"]),
        ("{'first_name': 'Ana', 'last_name': \"O'Brien\"}", ["Ana O'Brien"]),
        ('{"customer": {"name": "Ana Ruiz", "tier": 2}}', ["Ana Ruiz"]),
        ('{"name": "Ana Ruiz", "email": "ana@example.com"}', ["Ana Ruiz"]),
        ('{"authors": ["Ana Ruiz", "Ion Popescu"]}', ["Ana Ruiz", "Ion Popescu"]),
    ],
)
def test_json_in_tool_result(text: str, expected: list[str]) -> None:
    assert registered(tool_result(text), "jsonl") == expected


@pytest.mark.parametrize(
    "text",
    [
        '{"first_name": "Ana"}, {"last_name": "Ruiz"}',
        '{"displayName": "Ana Ruiz"}',
        '"from": {"name": "Madrid Barajas", "code": "MAD"}, "to": {"name": "Penn Station"}',
    ],
)
def test_json_in_text_non_names(text: str) -> None:
    assert registered(tool_result(text), "jsonl") == []


def test_json_text_pairs_within_300_characters() -> None:
    near = '{"first_name": "Ana",' + " " * 299 + '"last_name": "Ruiz"}'
    far = '{"first_name": "Ana",' + " " * 300 + '"last_name": "Ruiz"}'
    assert registered(tool_result(near), "jsonl") == ["Ana Ruiz"]
    assert registered(tool_result(far), "jsonl") == []


# --- keep ------------------------------------------------------------------------------------

KEEP_CASES = [
    ("identity", "text", "Ana Ruiz <ar@example.com>", "Ana Ruiz <{{EMAIL_1}}>"),
    ("mail_list", "text", "From: Ruiz, Ana <ar@example.com>", "From: Ruiz, Ana <{{EMAIL_1}}>"),
    ("shortlog", "text", "42\tAna Ruiz\n17\tAna Ruiz", "42\tAna Ruiz\n17\tAna Ruiz"),
    (
        "blame",
        "text",
        "3f1c2a9e (Ana Ruiz 2026-10-01 12:00:00 +0200  3) x = 1",
        "3f1c2a9e (Ana Ruiz 2026-10-01 12:00:00 +0200  3) x = 1",
    ),
    ("header_key", "text", "owner: Ana Ruiz", "owner: Ana Ruiz"),
    ("csv", "text", "name,email\nAna Ruiz,ana@example.com", "name,email\nAna Ruiz,{{EMAIL_1}}"),
    (
        "intro_from",
        "text",
        "This is Ana Ruiz from accounting.",
        "This is Ana Ruiz from accounting.",
    ),
    (
        "json_pair",
        "json",
        json.dumps({"firstName": "Ana", "lastName": "Ruiz"}),
        json.dumps({"firstName": "Ana", "lastName": "Ruiz"}),
    ),
    (
        "json_name",
        "json",
        json.dumps({"contact": {"name": "Ana Ruiz"}}),
        json.dumps({"contact": {"name": "Ana Ruiz"}}),
    ),
    (
        "json_list",
        "json",
        json.dumps({"authors": ["Ana Ruiz"]}),
        json.dumps({"authors": ["Ana Ruiz"]}),
    ),
]


def _no_anchors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(capture, "_identity_lines", lambda *_a, **_k: None)
    monkeypatch.setattr(capture, "_json_names", lambda *_a, **_k: None)
    monkeypatch.setattr(capture, "INTRO_FROM", re.compile(r"(?!)"))


@pytest.mark.parametrize(
    ("rule", "fmt", "text", "expected"), KEEP_CASES, ids=[c[0] for c in KEEP_CASES]
)
def test_keep_drops_every_identity_rule(
    rule: str, fmt: Format, text: str, expected: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert rule in rules(text, fmt)
    assert "Ana Ruiz" in registered(text, fmt)
    res = red(text, fmt, keep=["Ana Ruiz"])
    assert res.text == expected
    assert res.report["kept"] == 1
    _no_anchors(monkeypatch)
    assert red(text, fmt).text == expected


# --- noise -----------------------------------------------------------------------------------


def _noise_cases() -> list[tuple[str, list[str]]]:
    out: list[tuple[str, list[str]]] = []
    for raw in NOISE.read_text(encoding="utf-8").splitlines():
        if not raw or raw.startswith("#"):
            continue
        case, _, expected = raw.partition(" => ")
        text = case.replace("\\n", "\n").replace("\\t", "\t")
        out.append((text, sorted(e.strip() for e in expected.split(";") if e.strip())))
    return out


NOISE_CASES = _noise_cases()


def test_noise_fixture_holds_the_spec_cases() -> None:
    assert len(NOISE_CASES) == 92
    assert sum(1 for _, e in NOISE_CASES if e == ["Ana Ruiz"]) == 3


@pytest.mark.parametrize(("text", "expected"), NOISE_CASES)
def test_noise(text: str, expected: list[str]) -> None:
    assert registered(text) == expected


# --- no change -------------------------------------------------------------------------------

# sha256 of the output bytes and the map JSON of each fixture, taken on dev before identity
# anchors were added. The map digest leaves out piigex_version, which changes every release.
DIGESTS = {
    "chat_log.md": (
        "4c9ec0af737de3b6bea2a328c31e715ab5c467616a04f147a9d21e6db2e9ca59",
        "3ccd19f78e930957b865f31825e4fb857babbebefba0c9bb1254e9ef0b5f3ea7",
    ),
    "chatgpt_conversations.json": (
        "83599d01e919a048e5e9164368eb3265a9c0c02cfb48ac322fb0143ca54464f8",
        "4fc42350dd3f65edb6290b4fd426490cee84bc678128771ccbb58b622aec162c",
    ),
    "claude_ai_export.json": (
        "5204454896d9709df31c76fbc2b2007ca453d4346bf7290cdba951dbe928cb0a",
        "4fc42350dd3f65edb6290b4fd426490cee84bc678128771ccbb58b622aec162c",
    ),
    "claude_code_session.jsonl": (
        "1da240ed12fce640882d392f6373ba4c4850f058d5e092ada43a8614f59aa8e4",
        "f6abe6a11d600ae4d7e29d122a4952284dd7bcfb9b43f3831f32feb7508657e1",
    ),
    "codex_session.jsonl": (
        "a1fa2ba9285464e5160a091fc54fe6dd83d131ffb1aa47aee654ea2e349c2094",
        "f6abe6a11d600ae4d7e29d122a4952284dd7bcfb9b43f3831f32feb7508657e1",
    ),
    "e2e_chat.md": (
        "d12eb8480085e2ed7f3e33a67df824147d33265ede1f1fc670904e442b2e226d",
        "b3833283ae3f00bd2c1980a5e23fdee67e41591e0415a70a1a5120f6dd75b12a",
    ),
    "e2e_claude_code.jsonl": (
        "561fe865dbd90857a79bdaadf5804a8b985be1fc4dd41735f23856c9fa184762",
        "a61c4ff644c26f64c2a08adabd1bf96d166c9b9857ff7dca6365f2e7b65a3ba1",
    ),
    "generic_messages.json": (
        "2f8c6bf3e6a27f1338c8cd1a87cdc4c6d0869ed44c77fe5c1ff00c3026a9f041",
        "4fc42350dd3f65edb6290b4fd426490cee84bc678128771ccbb58b622aec162c",
    ),
}


def test_fixture_digests_pin_every_transcript() -> None:
    assert sorted(DIGESTS) == sorted(p.name for p in (FIXTURES / "transcripts").iterdir())


@pytest.mark.parametrize("name", sorted(DIGESTS))
def test_fixture_output_is_unchanged(name: str) -> None:
    res = TranscriptRedactor().redact_file(FIXTURES / "transcripts" / name)
    out = hashlib.sha256(res.to_bytes()).hexdigest()
    assert res.token_map["piigex_version"] == PIIGEX_VERSION
    unversioned = {k: v for k, v in res.token_map.items() if k != "piigex_version"}
    mp = hashlib.sha256(dump_map(unversioned).encode("utf-8")).hexdigest()
    assert (out, mp) == DIGESTS[name]


def _bench() -> ModuleType:
    module = sys.modules.get("_script_bench")
    if module is None:
        spec = importlib.util.spec_from_file_location(
            "_script_bench", ROOT / "scripts" / "bench.py"
        )
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
    return module


def test_bench_transcript_registers_no_person() -> None:
    text = _bench().build_transcript(0.5)
    assert registered(text) == []


# --- adversarial input -----------------------------------------------------------------------

# (prefix, repeated unit, suffix, n): the text holds the unit n times, then 4n times. The
# time for 4n must stay under 7 times the time for n (a quadratic scan takes 16 times), so
# the check holds whatever the size.
ADVERSARIAL = [
    ("", "Ana Ruiz <ar@example.com> ", "", 5_000),
    ("", "Ana Ruiz,ana@example.com\n", "", 5_000),
    ("", "x, ", "ana@example.com", 25_000),
    ("", '"first_name": "Ana", ', "", 5_000),
    ("", '"last_name": "Ruiz", ', "", 5_000),
    ("owner: ", " ", "x", 50_000),
    ("owner:\n", "  - Ana Ruiz\n", "", 5_000),
    ("", "maintainers:\n", "", 5_000),
    ("", "42\tAna Ruiz\n", "", 5_000),
    ("From: ", "Ana Ruiz <ar@example.com>; ", "", 5_000),
    ("3f1c2a9e (", "Ana ", "", 15_000),
    ("", "author Ana Ruiz\n", "", 5_000),
    ("", "Ana Ruiz (3):\n", "", 5_000),
    ("", "This is ", "", 5_000),
    ("", "[", '"name": "Ana Ruiz"', 25_000),
    ("maintainers:\n", "  - name: Ana Ruiz\n", "", 5_000),
    ("", "- maintainers:\n", "", 5_000),
    ("maintainers:\n", "- Ana Ruiz\n", "", 5_000),
    ("     1→xxxxxxxxxx\n", "     2→owner: Ana Ruiz\n", "", 5_000),
]


@pytest.mark.parametrize(("prefix", "unit", "suffix", "n"), ADVERSARIAL, ids=lambda v: repr(v)[:20])
def test_identity_anchors_are_linear_on_adversarial_input(
    prefix: str, unit: str, suffix: str, n: int
) -> None:
    small = formats.read_segments(prefix + unit * n + suffix, "text")
    large = formats.read_segments(prefix + unit * (4 * n) + suffix, "text")
    # The fastest of three alternating runs keeps a busy machine from skewing the ratio, and
    # a ratio spoiled by a burst of load is measured again: a quadratic scan fails every time.
    ratios: list[float] = []
    for _attempt in range(3):
        t_small = t_large = float("inf")
        for _ in range(3):
            t_small = min(t_small, cpu_per_call(capture.capture, small, at_least=0.2))
            t_large = min(t_large, cpu_per_call(capture.capture, large, at_least=0.2))
        assert t_large < 5.0
        ratios.append(t_large / t_small)
        if ratios[-1] < 7:
            return
    pytest.fail(f"4n/n time ratios {ratios} are all 7 or more")


# --- review round 1 --------------------------------------------------------------------------


def test_identity_person_keeps_a_one_word_cue_alias() -> None:
    # dev: "My name is {{PERSON_1}}.\n{{PERSON_1}} Nowak <{{EMAIL_1}}>\n{{PERSON_1}} left."
    res = red("My name is Will.\nWill Nowak <wn@example.com>\nWill left.")
    assert res.text == "My name is {{PERSON_1}}.\n{{PERSON_1}} <{{EMAIL_1}}>\n{{PERSON_1}} left."
    res = red("My name is Mark.\nname,email\nMark Nowak,mn@example.com\nMark left.")
    assert res.text == (
        "My name is {{PERSON_1}}.\nname,email\n{{PERSON_1}},{{EMAIL_1}}\n{{PERSON_1}} left."
    )


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "Pani Anna Park przyszła.\nAnna Park <ap@example.com>\nPark wyszła.",
            "Pani {{PERSON_1}} przyszła.\n{{PERSON_1}} <{{EMAIL_1}}>\n{{PERSON_1}} wyszła.",
        ),
        (
            "Merhaba Jo Park!\nJo Park <jo@example.com>\nPark did it",
            "Merhaba {{PERSON_1}}!\n{{PERSON_1}} <{{EMAIL_1}}>\n{{PERSON_1}} did it",
        ),
        (
            "Merhaba Jo Park!\nowner: Jo Park\nPark did it",
            "Merhaba {{PERSON_1}}!\nowner: {{PERSON_1}}\n{{PERSON_1}} did it",
        ),
        (
            "Merhaba Jo Park!\nname,email\nJo Park,jo@example.com\nPark did it",
            "Merhaba {{PERSON_1}}!\nname,email\n{{PERSON_1}},{{EMAIL_1}}\n{{PERSON_1}} did it",
        ),
        (
            'Merhaba Jo Park!\n{"first_name": "Jo", "last_name": "Park"}\nPark did it',
            'Merhaba {{PERSON_1}}!\n{"first_name": "{{PERSON_1}}", "last_name": "{{PERSON_1}}"}'
            "\n{{PERSON_1}} did it",
        ),
        (
            "Pan Will Nowak przyszedł.\nMy name is Will.\nWill Nowak <wn@example.com>\nWill left.",
            "Pan {{PERSON_1}} przyszedł.\nMy name is {{PERSON_1}}.\n{{PERSON_1}} <{{EMAIL_1}}>"
            "\n{{PERSON_1}} left.",
        ),
    ],
)
def test_identity_anchor_keeps_a_pack_person_as_on_dev(text: str, expected: str) -> None:
    assert red(text).text == expected


def test_text_email_pair_must_be_near_the_name() -> None:
    far = '{"email": "ip@example.com", ' + "word " * 80 + '"name": "Ion Popescu"}'
    assert registered(tool_result(far), "jsonl") == []
    filler = "x" * 320
    log = "".join(
        f'2026-11-09T10:00:0{i}Z INFO "email": "user{i}@example.com" trace={filler}\n'
        for i in range(3)
    )
    assert registered(tool_result(log + '"name": "Ioana Marin"'), "jsonl") == []
    near = '"email": "im@example.com", "name": "Ioana Marin"'
    assert registered(tool_result(near), "jsonl") == ["Ioana Marin"]


READ_CASES = [
    ("     1→# contacts\n     2→Ana Ruiz <ar@example.com>", "     2→{{PERSON_1}} <{{EMAIL_1}}>"),
    ("     1→From: Ruiz, Ana <ar@example.com>", "     1→From: {{PERSON_1}} <{{EMAIL_1}}>"),
    ("     1→name,email\n     2→Ana Ruiz,ar@example.com", "     2→{{PERSON_1}},{{EMAIL_1}}"),
    ("     1→owner: Ana Ruiz", "     1→owner: {{PERSON_1}}"),
    (
        "     1→maintainers:\n     2→  - Ana Ruiz\n     3→  - name: Ion Popescu",
        "     2→  - {{PERSON_1}}\n     3→  - name: {{PERSON_2}}",
    ),
    (
        "     1→cff-version: 1.2.0\n     2→authors:\n     3→  - family-names: Ruiz\n"
        "     4→    given-names: Ana",
        "     3→  - family-names: {{PERSON_1}}\n     4→    given-names: {{PERSON_1}}",
    ),
    (
        '     1→{\n     2→  "first_name": "Ana",\n     3→  "last_name": "Ruiz"\n     4→}',
        '     2→  "first_name": "{{PERSON_1}}",\n     3→  "last_name": "{{PERSON_1}}"',
    ),
]


@pytest.mark.parametrize(("text", "expected"), READ_CASES)
def test_identity_lines_inside_claude_code_read_output(text: str, expected: str) -> None:
    line = tool_result(text)
    assert registered(line, "jsonl") in (["Ana Ruiz"], ["Ana Ruiz", "Ion Popescu"])
    out = json.loads(red(line, "jsonl").text)
    assert expected in out["message"]["content"][0]["content"]


def test_yaml_list_at_the_key_column() -> None:
    assert registered("maintainers:\n- Ana Ruiz\n- Ion Popescu") == ["Ana Ruiz", "Ion Popescu"]
    assert registered("maintainers:\n- Ana Ruiz\nnotes: x\n- Ion Popescu") == ["Ana Ruiz"]
    assert registered("- maintainers:\n- Ana Ruiz") == []


@pytest.mark.parametrize(
    "text",
    ["New York Times <news@example.com>", "Contact: Data Protection Officer <dpo@example.com>"],
)
def test_leading_words_stop_at_a_display_name_word(text: str) -> None:
    assert registered(text) == []


def test_identity_cache_is_cleared_after_capture() -> None:
    capture.capture(formats.read_segments("Ana Ruiz <ar@example.com>", "text"))
    assert capture._identity_shape.cache_info().currsize == 0
    assert capture.identity_name("Ana Ruiz " * 30) is None


# --- review round 2 --------------------------------------------------------------------------


def test_single_word_keep_is_kept_when_an_identity_person_absorbs_it() -> None:
    # dev: "My name is Will.\nWill Nowak <{{EMAIL_1}}>\nWill left." with kept=1.
    res = red("My name is Will.\nWill Nowak <wn@example.com>\nWill left.", keep=["Will"])
    lines = res.text.split("\n")
    assert lines[0] == "My name is Will."
    assert lines[2] == "Will left."
    assert res.report["kept"] >= 1


@pytest.mark.parametrize("word", ["Ping", "Ask", "Via", "Maintainer"])
def test_contact_word_before_a_name_is_not_part_of_it(word: str) -> None:
    text = f"{word} Ana Ruiz <ar@example.com>\nAna Ruiz called."
    assert registered(text) == ["Ana Ruiz"]
    assert red(text).text == f"{word} {{{{PERSON_1}}}} <{{{{EMAIL_1}}}}>\n{{{{PERSON_1}}}} called."
    kept = red(text, keep=["Ana Ruiz"])
    assert kept.text == f"{word} Ana Ruiz <{{{{EMAIL_1}}}}>\nAna Ruiz called."
    assert kept.report["kept"] == 1


def test_greeting_before_a_name_is_dropped() -> None:
    assert registered("Hello Ana Ruiz <ar@example.com>") == ["Ana Ruiz"]


@pytest.mark.parametrize(
    "text",
    [
        "Sent by Ana Ruiz <ar@example.com>",
        "Approved by Ana Ruiz <ar@example.com>",
        "Forwarded from Ana Ruiz <ar@example.com>",
        "Reach out to Ana Ruiz <ar@example.com>",
        "Talk to Ana Ruiz <ar@example.com>",
        "Ana Ruiz <ar\uff20example.com>",
    ],
)
def test_known_limits_register_nothing_as_on_dev(text: str) -> None:
    assert registered(text) == []


def test_header_value_after_a_no_break_space() -> None:
    assert red("owner:\u00a0Ana Ruiz").text == "owner:\u00a0{{PERSON_1}}"


# --- eval findings ----------------------------------------------------------------------------
# A: an accented name next to its own ASCII email takes its spelling from the text.


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "Ayşe Yılmaz <ayse.yilmaz@example.com>\nLater: Ayşe said hi.\n",
            "{{PERSON_1}} <{{EMAIL_1}}>\nLater: {{PERSON_1}} said hi.\n",
        ),
        (
            "Marta Núñez <marta.nunez@example.com>\nLater: Marta said hi.\n",
            "{{PERSON_1}} <{{EMAIL_1}}>\nLater: {{PERSON_1}} said hi.\n",
        ),
        (
            "José Gómez <jose.gomez@example.com>\nLater: José said hi.\n",
            "{{PERSON_1}} <{{EMAIL_1}}>\nLater: {{PERSON_1}} said hi.\n",
        ),
        (
            "Lucía Ferrandis <lucia.ferrandis@example.com>\nLater: Lucía said hi.\n",
            "{{PERSON_1}} <{{EMAIL_1}}>\nLater: {{PERSON_1}} said hi.\n",
        ),
        (
            "name,email\nAyşe Yılmaz,ayse.yilmaz@example.com\n",
            "name,email\n{{PERSON_1}},{{EMAIL_1}}\n",
        ),
        ("Marta Núñez wrote.\nmarta.nunez@example.com\n", "{{PERSON_1}} wrote.\n{{EMAIL_1}}\n"),
        (
            "3a4b5c6 Ayşe Yılmaz <ayse.yilmaz@example.com> Retry failed refunds\n"
            "Ayse fixed it, Ayşe said.\n",
            "3a4b5c6 {{PERSON_1}} <{{EMAIL_1}}> Retry failed refunds\n"
            "{{PERSON_1}} fixed it, {{PERSON_1}} said.\n",
        ),
        (
            "Marta Núñez <marta.nunez@example.com>\nMarta Nuñez wrote it.\n",
            "{{PERSON_1}} <{{EMAIL_1}}>\n{{PERSON_1}} wrote it.\n",
        ),
        (
            "AYŞE YILMAZ <ayse.yilmaz@example.com>\nLater: Ayşe Yılmaz said hi.\n",
            "{{PERSON_1}} <{{EMAIL_1}}>\nLater: {{PERSON_1}} said hi.\n",
        ),
    ],
)
def test_accented_name_beside_its_ascii_mailbox(text: str, expected: str) -> None:
    assert red(text).text == expected


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("Ayşe Yılmaz <ayse.yilmaz@example.com>\nLater: Ayşe said hi.\n", "Ayşe Yılmaz"),
        ("AYŞE YILMAZ <ayse.yilmaz@example.com>\nLater: Ayşe Yılmaz said hi.\n", "Ayşe Yılmaz"),
        ("Marta Núñez wrote.\nmarta.nunez@example.com\n", "Marta Núñez"),
    ],
)
def test_accented_mailbox_person_keeps_the_written_spelling(text: str, value: str) -> None:
    assert map_values(red(text)) == [value]


def test_two_persons_with_one_surname_key() -> None:
    res = red(
        "Ana Nuñez <an@example.com>\nMarta Núñez <marta.nunez@example.com>\n"
        "Later: Marta Núñez said hi.\n"
    )
    assert res.text == (
        "{{PERSON_1}} <{{EMAIL_1}}>\n{{PERSON_2}} <{{EMAIL_2}}>\nLater: {{PERSON_2}} said hi.\n"
    )
    assert map_values(res) == ["Ana Nuñez", "Marta Núñez"]


def test_second_spelling_of_a_mailbox_word_is_a_twin() -> None:
    text = "Marta Núñez <marta.nunez@example.com>\nMarta Nuñez wrote it.\n"
    reg = Registry.build(formats.read_segments(text, "text"))
    assert [p.name for p in reg.persons] == ["Marta Núñez"]
    assert reg.persons[0].twins == ((("Marta", "Nuñez"), ("Marta", "Nuñez"), False, False),)


def test_local_part_spelling_is_a_twin_when_the_case_differs() -> None:
    reg = Registry.build(formats.read_segments("Ana MacÉwan <ana.macewan@example.com>\n", "text"))
    assert [p.name for p in reg.persons] == ["Ana MacÉwan"]
    assert reg.persons[0].twins == ((("Ana", "Macewan"), ("Ana", "Macewan"), False, False),)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "Ayşe Yılmaz <ay@example.com>\nLater: Ayşe said hi.\n",
            "{{PERSON_1}} <{{EMAIL_1}}>\nLater: {{PERSON_1}} said hi.\n",
        ),
        (
            "Ali Demir <ali.demir@example.com>\nLater: Ali said hi.\n",
            "{{PERSON_1}} <{{EMAIL_1}}>\nLater: Ali said hi.\n",
        ),
    ],
)
def test_mailbox_cases_as_on_dev(text: str, expected: str) -> None:
    assert red(text).text == expected


def test_ascii_mailbox_name_as_on_dev() -> None:
    res = red("contact ana.ruiz@example.com\nAna will reply\n")
    assert res.text == "contact {{EMAIL_1}}\n{{PERSON_1}} will reply\n"
    assert map_values(res) == ["Ana Ruiz"]


# C: a shortlog or identity line in a JSON string inside a JSON value.


def nested(body: str) -> str:
    outer = json.dumps({"type": "function_call_output", "output": json.dumps({"output": body})})
    out = json.loads(red(outer, "json").text)["output"]
    assert isinstance(out, str)
    inner = json.loads(out)["output"]
    assert isinstance(inner, str)
    return inner


C_NESTED = [
    (
        "    17\tAna Ruiz <ar@example.com>\n     3\tAli Demir <ali@example.com>\n",
        "    17\t{{PERSON_1}} <{{EMAIL_1}}>\n     3\t{{PERSON_2}} <{{EMAIL_2}}>\n",
    ),
    ("    17\tAna Ruiz\n     3\tAli Demir", "    17\t{{PERSON_1}}\n     3\t{{PERSON_2}}"),
    (
        "    17\tAna Ruiz <ar@example.com>\n     3\tAli Demir <ali@example.com>",
        "    17\t{{PERSON_1}} <{{EMAIL_1}}>\n     3\t{{PERSON_2}} <{{EMAIL_2}}>",
    ),
    ("Attendees:\n- Will Hartley\n- Ion Popescu", "Attendees:\n- {{PERSON_1}}\n- {{PERSON_2}}"),
    ("    3\tAli Demir <ali@example.com>", "    3\t{{PERSON_1}} <{{EMAIL_1}}>"),
    ('"Ali Demir" <ali@example.com>\n', '"{{PERSON_1}}" <{{EMAIL_1}}>\n'),
    (
        "Author: Ali Demir <ali@example.com>\\nDate: x\n",
        "Author: {{PERSON_1}} <{{EMAIL_1}}>\\nDate: x\n",
    ),
]


@pytest.mark.parametrize(("body", "expected"), C_NESTED)
def test_identity_lines_in_a_json_string_inside_a_json_value(body: str, expected: str) -> None:
    assert nested(body) == expected


def test_identity_lines_in_a_truncated_json_string() -> None:
    t = json.dumps(
        {
            "type": "function_call_output",
            "output": '{"output": "    17\\tAna Ruiz <ar@example.com>\\n'
            "     3\\tAli Demir <ali@example.com>\\n",
        }
    )
    assert json.loads(red(t, "json").text)["output"] == (
        '{"output": "    17\\t{{PERSON_1}} <{{EMAIL_1}}>\\n     3\\t{{PERSON_2}} <{{EMAIL_2}}>\\n'
    )


def test_plain_shortlog_as_on_dev() -> None:
    text = "    17\tAna Ruiz <ar@example.com>\n     3\tAli Demir <ali@example.com>\n"
    assert red(text).text == (
        "    17\t{{PERSON_1}} <{{EMAIL_1}}>\n     3\t{{PERSON_2}} <{{EMAIL_2}}>\n"
    )


# D: CRLF line endings.


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "Attendees:\r\n- Will Hartley\r\n- Ion Popescu\r\n\r\nnotes\r\n",
            "Attendees:\r\n- {{PERSON_1}}\r\n- {{PERSON_2}}\r\n\r\nnotes\r\n",
        ),
        (
            "**Attendees:**\r\n- Will Hartley\r\n\r\nnotes\r\n",
            "**Attendees:**\r\n- {{PERSON_1}}\r\n\r\nnotes\r\n",
        ),
        (
            "authors:\r\n  - name: Will Hartley\r\n\r\nx\r\n",
            "authors:\r\n  - name: {{PERSON_1}}\r\n\r\nx\r\n",
        ),
    ],
)
def test_header_lists_at_a_crlf_line_end(text: str, expected: str) -> None:
    assert red(text).text == expected
    lf = text.replace("\r\n", "\n")
    assert red(lf).text == expected.replace("\r\n", "\n")


_LINE_READERS = {
    "header list": "Attendees:\n- Will Hartley\n- Ion Popescu\n\nnotes\n",
    "header list bold": "**Attendees:**\n- Will Hartley\n\nnotes\n",
    "header list yaml name": "authors:\n  - name: Will Hartley\n\nx\n",
    "header list cff": "authors:\n  - given-names: Will\n    family-names: Hartley\n\nx\n",
    "header value": "Reviewer: Will Hartley\nok\n",
    "mail header": (
        "From: Will Hartley <wh@example.com>\nTo: Ion Popescu <ip@example.com>\n\nok\n"
    ),
    "angle line": "Will Hartley <wh@example.com>\nok\n",
    "shortlog -sne": (
        "    17\tWill Hartley <wh@example.com>\n     9\tIon Popescu <ip@example.com>\n"
    ),
    "shortlog -sn": "    17\tWill Hartley\n     9\tIon Popescu\n",
    "shortlog default": (
        "Will Hartley (2):\n      Fix a\n      Fix b\n\nIon Popescu (1):\n      Fix c\n"
    ),
    "blame": "1a2b3c4d (Will Hartley 2026-11-03 09:41:00 +0100 20) x = 1\n",
    "porcelain": "author Will Hartley\nauthor-mail <wh@example.com>\n",
    "git author": "commit 1a2b3c4d\nAuthor: Will Hartley <wh@example.com>\nDate: x\n",
    "git config": "git config --global user.name Will Hartley\nok\n",
    "git section": "[user]\n\tname = Will Hartley\n\temail = wh@example.com\n",
    "speaker labels": (
        "Will Hartley: hi\nIon Popescu: hello\nWill Hartley: bye\nIon Popescu: ok\n"
    ),
    "signature": "Thanks for the help.\n\nBest regards,\nWill Hartley\n",
    "salutation": "Dear Will Hartley,\nthanks\n",
    "csv": "name,email\nWill Hartley,wh@example.com\nIon Popescu,ip@example.com\n",
    "prompt": "mnunez@workbox:~/repo$ ls\nok\n",
    "sftp end of line": "sftp mnunez@workbox\nok\n",
    "scp colon": "scp a.txt mnunez@workbox:/tmp\nok\n",
    "ssh": "ssh mnunez@workbox\nok\n",
    "read view": "     1→Will Hartley <wh@example.com>\n     2→x\n",
    "fence": "```\nWill Hartley <wh@example.com>\n```\nWill said hi.\n",
}


@pytest.mark.parametrize("lf", list(_LINE_READERS.values()), ids=list(_LINE_READERS))
def test_line_readers_read_crlf_as_lf(lf: str) -> None:
    crlf = lf.replace("\n", "\r\n")
    assert red(crlf).text.replace("\r\n", "\n") == red(lf).text


# C, review round 1: a quoted escape on a real line must not hide the names around it. The
# line readers read the raw text and the escape view, so each case gives dev's output.


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            'name,email,note\nAli Demir,ali@example.com,"c\\nd"\nIon Popescu,ip@example.com,x\n',
            'name,email,note\n{{PERSON_1}},{{EMAIL_1}},"c\\nd"\n{{PERSON_2}},{{EMAIL_2}},x\n',
        ),
        (
            'name,email,"no\\tte"\nAli Demir,ali@example.com,x\nIon Popescu,ip@example.com,y\n',
            'name,email,"no\\tte"\n{{PERSON_1}},{{EMAIL_1}},x\n{{PERSON_2}},{{EMAIL_2}},y\n',
        ),
        (
            'Reviewers: Ana Ruiz, "x\\ty", Ali Demir\nok\n',
            'Reviewers: {{PERSON_1}}, "x\\ty", {{PERSON_2}}\nok\n',
        ),
        (
            'Attendees:\n- "x\\ty"\n- Will Hartley\n- Ion Popescu\n\nok\n',
            'Attendees:\n- "x\\ty"\n- {{PERSON_1}}\n- {{PERSON_2}}\n\nok\n',
        ),
        (
            'Attendees:\n- Will Hartley "x\\ty"\n- Ion Popescu\n\nok\n',
            'Attendees:\n- {{PERSON_1}} "x\\ty"\n- {{PERSON_2}}\n\nok\n',
        ),
        (
            '    17\tAna Ruiz "\\n"\n     3\tAli Demir\n',
            '    17\tAna Ruiz "\\n"\n     3\t{{PERSON_1}}\n',
        ),
    ],
)
def test_quoted_escape_on_a_real_line_keeps_the_readers(text: str, expected: str) -> None:
    assert red(text).text == expected


# A, review round 1: the display spelling is the most frequent written form, and the spellings
# kept per key are capped, so many spellings of one key stay linear.


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("Ana Ruiz wrote. Rüiz here.\nana.ruiz@example.com\n", "Ana Ruiz"),
        # "Will" is a common word, so will.hartley@ registers no person (as on dev); this is
        # the same check with a name the mailbox registers.
        (
            "Ion Popescu wrote. Popescu said. Popéscu said. Popescu left.\n"
            "ion.popescu@example.com\n",
            "Ion Popescu",
        ),
        ("Marta Nuñez wrote. Núñez said. Núñez left.\nmarta.nunez@example.com\n", "Marta Núñez"),
    ],
)
def test_mailbox_person_takes_the_most_frequent_spelling(text: str, value: str) -> None:
    assert map_values(red(text)) == [value]


def test_less_frequent_accented_spelling_is_still_redacted() -> None:
    text = "Ana Ruiz wrote. Rüiz here.\nana.ruiz@example.com\n"
    assert red(text).text == "{{PERSON_1}} wrote. {{PERSON_1}} here.\n{{EMAIL_1}}\n"


def _spellings(n: int) -> list[str]:
    import itertools

    vowels = ["aáàâäã", "eéèêëē", "oóòôöõ", "iíìîïī", "uúùûüū"]
    out: list[str] = []
    for a, e, o, i, u in itertools.product(*vowels):
        out.append(f"T{a}l{e}v{o}r{i}{u}")
        if len(out) == n:
            break
    return out


def test_many_spellings_of_one_mailbox_key_stay_linear() -> None:
    def text(n: int) -> str:
        lines = [f"Marta {w} wrote.\nmarta.talevoriu@example.com\n" for w in _spellings(n)]
        return "".join(lines)

    small = formats.read_segments(text(500), "text")
    large = formats.read_segments(text(2000), "text")
    ratios: list[float] = []
    for _attempt in range(3):
        t_small = t_large = float("inf")
        for _ in range(3):
            t_small = min(t_small, cpu_per_call(Registry.build, small, at_least=0.2))
            t_large = min(t_large, cpu_per_call(Registry.build, large, at_least=0.2))
        assert t_large < 20.0
        ratios.append(t_large / t_small)
        if ratios[-1] < 7:
            return
    pytest.fail(f"4n/n time ratios {ratios} are all 7 or more")


# A, review round 2: ASCII case forms share one bucket, and the mailbox twins of one
# redaction have a budget.


def test_ascii_case_forms_do_not_crowd_out_an_accented_spelling() -> None:
    text = (
        "Nunez NUNEZ NUnez NuNez NunEz NuneZ NUNez NUNEz.\nNúñez here.\n"
        "marta.nunez@example.com\nMarta Núñez said. Núñez left.\n"
    )
    out = red(text).text
    assert "Núñez" not in out
    assert out.count("{{PERSON_1}}") >= 4


def _first_names(n: int) -> list[str]:
    import itertools

    syllables = ["ka", "le", "mi", "no", "ru", "sa", "te", "vi", "zo", "pa", "bo", "du"]
    out: list[str] = []
    for a, b, c in itertools.product(syllables, repeat=3):
        out.append((a + b + c).capitalize())
        if len(out) == n:
            break
    return out


_NUNEZ = "Núnez Nùnez Nûnez Nünez Nūnez Nŭnez Nůnez Nűnez"


def _nunez_persons(n: int) -> str:
    return "".join(f"{f.lower()}.nunez@example.com\n{_NUNEZ} {f}\n" for f in _first_names(n))


def test_mailbox_twins_have_a_budget() -> None:
    reg = Registry.build(formats.read_segments(_nunez_persons(100), "text"))
    assert len(reg.persons) == 100
    assert sum(len(p.twins) for p in reg.persons) <= 64


# The literal 100 against 400 persons ratio is no bound here: pass 2 scans the text once per
# person alternation, so dev itself grows about 15 times on this input. The twins must not
# add to that: 400 persons with eight spellings each cost at most 4 times the same text with
# one accented spelling, which has no twins. That is about 1.3 times with the budget and
# 8 to 12 without it. An ASCII spelling is no baseline: an accented name has about 7 times as many
# aliases (folds, NFD, escapes) with no twin at all, and what they cost varies by machine.
def test_mailbox_twins_keep_the_cost_of_many_persons_bounded() -> None:
    accented = _nunez_persons(400)
    single = accented.replace(_NUNEZ, " ".join(["Núnez"] * 8))

    def run(text: str) -> object:
        return red(text).text

    ratios: list[float] = []
    for _attempt in range(3):
        t_single = t_accented = float("inf")
        for _ in range(3):
            t_single = min(t_single, cpu_per_call(run, single, at_least=0.2))
            t_accented = min(t_accented, cpu_per_call(run, accented, at_least=0.2))
        assert t_accented < 20.0
        ratios.append(t_accented / t_single)
        if ratios[-1] < 4:
            return
    pytest.fail(f"eight/one spelling time ratios {ratios} are all 4 or more")
