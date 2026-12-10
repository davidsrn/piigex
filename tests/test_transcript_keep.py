from __future__ import annotations

from typing import Any

import pytest

from piigex.transcript import capture
from piigex.transcript.capture import SelfIdentity
from piigex.transcript.redactor import TranscriptRedactor, TranscriptResult, _Watch
from piigex.transcript.registry import Registry
from piigex.transcript.segments import Segment

# All names below are fictional; the places and products are only strings.

WARM = "Hello Costa Rica!\nCosta Rica is warm."


@pytest.fixture(autouse=True)
def no_real_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom() -> SelfIdentity:
        raise AssertionError("tests must never read the real identity")

    monkeypatch.setattr(capture, "read_self_identity", boom)


def red(text: str, **kwargs: Any) -> TranscriptResult:
    fmt = kwargs.pop("format", "auto")
    return TranscriptRedactor(**kwargs).redact_text(text, format=fmt)


def seg(text: str) -> Segment:
    return Segment(0, text, "conversation", (), False, False)


def build(text: str, **kwargs: Any) -> Registry:
    return Registry.build([seg(text)], **kwargs)


def needles(reg: Registry) -> str | None:
    pattern = _Watch(reg).persons
    return None if pattern is None else pattern.pattern


# --- basic case and whole-name matching ------------------------------------------------------


def test_keep_leaves_a_wrongly_found_name_unchanged() -> None:
    assert red(WARM).text == "Hello {{PERSON_1}}!\n{{PERSON_1}} is warm."
    res = red(WARM, keep=["Costa Rica"])
    assert res.text == WARM
    assert res.token_map["tokens"] == {}
    assert res.report["kept"] == 1


def test_keep_matches_the_whole_name_only() -> None:
    longer = "Hello Costa Rica Today!\nCosta Rica Today is warm."
    assert red(longer, keep=["Costa Rica"]).text == red(longer).text
    assert red(longer, keep=["Costa Rica"]).report["kept"] == 0
    intro = "Hi, my name is Ana Costa.\nAna Costa again."
    assert red(intro, keep=["Costa Rica"]).text == red(intro).text
    assert red(intro, keep=["Costa"]).text == red(intro).text
    assert red(intro, keep=["Ana"]).text == red(intro).text


def test_kept_place_does_not_protect_a_real_persons_words() -> None:
    text = "Hi, my name is Ana Costa.\nHello Costa Rica!\nCosta Rica is warm."
    res = red(text, keep=["Costa Rica"])
    assert res.text == (
        "Hi, my name is {{PERSON_1}}.\nHello {{PERSON_1}} Rica!\n{{PERSON_1}} Rica is warm."
    )
    assert "Costa" not in res.text
    assert [e["value"] for e in res.token_map["tokens"].values()] == ["Ana Costa"]


def test_keep_without_particle_does_not_drop_a_name_with_one() -> None:
    text = "Hi, my name is Ana de Costa.\nAna de Costa again."
    res = red(text, keep=["Ana Costa"])
    assert res.text == red(text).text
    assert "{{PERSON_1}}" in res.text and "Costa" not in res.text
    assert res.report["kept"] == 0


@pytest.mark.parametrize(
    "entry", ["costa rica", "COSTA RICA", "  Costa \t Rica  ", "cOsTa rIcA", "Côsta Rica"]
)
def test_keep_entries_are_folded(entry: str) -> None:
    res = red(WARM, keep=[entry])
    assert res.text == WARM
    assert res.report["kept"] == 1


def test_keep_folds_accents_of_the_found_name() -> None:
    text = "Hello Bogotá Rica!\nBogotá Rica is far."
    assert red(text).text != text
    assert red(text, keep=["Bogota Rica"]).text == text
    assert red(text, keep=["BOGOTÁ RICA"]).text == text


# --- every automatic source -----------------------------------------------------------------


SOURCES = [
    pytest.param(
        "Hi, my name is Costa Rica.\nCosta Rica is warm.", "Costa Rica", "auto", id="strong-intro"
    ),
    pytest.param(
        "I am Costa Rica, hi.\nCosta Rica is warm.", "Costa Rica", "auto", id="weak-intro"
    ),
    pytest.param("Benim adım Costa Rica.\nCosta Rica sıcak.", "Costa Rica", "auto", id="pack-cue"),
    pytest.param(
        "Merhaba Costa Rica!\nCosta Rica sıcak.", "Costa Rica", "auto", id="pack-greeting"
    ),
    pytest.param(
        "Thanks Visual Studio!\nVisual Studio is open.", "Visual Studio", "auto", id="greeting"
    ),
    pytest.param(
        "I spoke with Dr Costa Rica yesterday.\nCosta Rica is warm.",
        "Costa Rica",
        "auto",
        id="honorific",
    ),
    pytest.param(
        "Costa Rica is warm.\nBest regards,\nCosta Rica", "Costa Rica", "auto", id="sign-off"
    ),
    pytest.param(
        "Costa Rica: hi\nJo Park: hey\nCosta Rica: ok\nJo Park: sure\n",
        "Costa Rica",
        "text",
        id="speaker-label",
    ),
    pytest.param(
        '{"author": {"name": "Costa Rica"}, "text": "Costa Rica is warm"}',
        "Costa Rica",
        "json",
        id="json-field",
    ),
    pytest.param(
        "Author: Costa Rica <cr@example.com>\nCosta Rica wrote it.",
        "Costa Rica",
        "auto",
        id="git-author",
    ),
    pytest.param(
        'git config user.name "Costa Rica"\nCosta Rica wrote it.',
        "Costa Rica",
        "auto",
        id="git-config",
    ),
    pytest.param(
        "[user]\n  name = Costa Rica\nCosta Rica wrote it.", "Costa Rica", "auto", id="git-section"
    ),
    pytest.param(
        "contact costa.rica@example.com\nCosta said hi.", "Costa Rica", "auto", id="mailbox"
    ),
    pytest.param("ana@Anas-MacBook-Pro ~ % ls\nAna said hi.", "Ana", "auto", id="host"),
]


@pytest.mark.parametrize(("text", "entry", "fmt"), SOURCES)
def test_keep_applies_to_every_automatic_source(text: str, entry: str, fmt: str) -> None:
    before = red(text, format=fmt)
    assert before.report["tokens"].get("PERSON", 0) >= 1
    after = red(text, format=fmt, keep=[entry])
    assert "PERSON" not in after.report["tokens"]
    assert after.report["kept"] == 1
    assert after.report["audit"]["failures"] == 0
    assert entry.split()[0] in after.text


# --- one-word entries -----------------------------------------------------------------------


def test_one_word_entry_drops_a_one_word_person() -> None:
    text = "I spoke with Dr Costa yesterday.\nCosta is here."
    assert red(text).text == "I spoke with Dr {{PERSON_1}} yesterday.\n{{PERSON_1}} is here."
    res = red(text, keep=["Costa"])
    assert res.text == text
    assert res.report["kept"] == 1


def test_one_word_entry_keeps_the_variant_of_a_pack_only_person() -> None:
    text = "Benim adım Deniz Yılmaz.\n\nMerhaba Deniz!"
    reg = build(text)
    assert [(p.name, bool(p.packs), [m[0] for m in p.merged]) for p in reg.persons] == [
        ("Deniz Yılmaz", True, ["Deniz"])
    ]
    kept = build(text, keep=["Deniz"])
    assert kept.kept == 0
    assert needles(kept) == needles(reg)
    assert red(text, keep=["Deniz"]).text == red(text).text
    assert red(text, keep=["Deniz"]).map_json() == red(text).map_json()


def test_one_word_entry_never_drops_a_word_of_several_pack_only_persons() -> None:
    text = "Benim adım Deniz Yılmaz.\n\nBenim adım Deniz Kaya.\n\nMerhaba Deniz!"
    reg = build(text)
    # Today the word becomes a person of its own because it matches two persons.
    assert [p.name for p in reg.persons] == ["Deniz Yılmaz", "Deniz Kaya", "Deniz"]
    kept = build(text, keep=["Deniz"])
    assert [p.name for p in kept.persons] == [p.name for p in reg.persons]
    assert kept.kept == 0
    assert needles(kept) == needles(reg)
    assert red(text, keep=["Deniz"]).text == red(text).text
    assert red(text, keep=["Deniz"]).map_json() == red(text).map_json()


def test_one_word_entry_keeps_the_alias_of_a_longer_person() -> None:
    text = "Hi, my name is Ana Costa.\nI spoke with Dr Costa yesterday."
    reg = build(text)
    kept = build(text, keep=["Costa"])
    assert [p.name for p in kept.persons] == [p.name for p in reg.persons] == ["Ana Costa"]
    assert kept.kept == 0
    assert needles(kept) == needles(reg)
    assert red(text, keep=["Costa"]).text == red(text).text


# --- seeds win ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("Costa Rica", WARM + "\nHi, my name is Ana Costa.\nI spoke with Dr Costa."),
        ("Costa", WARM + "\nHi, my name is Ana Costa.\nI spoke with Dr Costa."),
        ("Ana Costa", WARM + "\nHi, my name is Ana Costa.\nI spoke with Dr Costa."),
        ("Costa", "I spoke with Dr Costa yesterday.\nCosta is here."),
        ("Costa", "Nothing to see here."),
    ],
)
def test_seed_wins_over_keep(name: str, text: str) -> None:
    seeded = red(text, names=[name])
    both = red(text, names=[name], keep=[name])
    assert both.text == seeded.text
    assert both.map_json() == seeded.map_json()
    assert both.report["kept"] == 0


def test_seed_from_self_wins_over_keep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        capture, "read_self_identity", lambda: SelfIdentity("Costa Rica", None, None)
    )
    seeded = red(WARM, self_identity=True)
    both = red(WARM, self_identity=True, keep=["Costa Rica"])
    assert both.text == seeded.text == "Hello {{PERSON_1}}!\n{{PERSON_1}} is warm."
    assert both.map_json() == seeded.map_json()


# --- report and Python API ------------------------------------------------------------------


def test_report_counts_distinct_dropped_groups() -> None:
    text = WARM + "\nThanks Visual Studio!\nHello Costa Rica again!\nVisual Studio is open."
    assert red(text).report["kept"] == 0
    assert red(text, keep=["Costa Rica"]).report["kept"] == 1
    res = red(text, keep=["Costa Rica", "Visual Studio", "costa rica"])
    assert res.report["kept"] == 2
    assert "PERSON" not in res.report["tokens"]
    assert red(text, keep=["Jo Park"]).report["kept"] == 0
    assert red(text, keep=["Jo Park"]).text == red(text).text


def test_report_kept_is_present_for_bytes_and_json() -> None:
    r = TranscriptRedactor(keep=["Costa Rica"])
    assert r.redact_bytes(WARM.encode("utf-8")).report["kept"] == 1
    obj = {"author": {"name": "Costa Rica"}, "text": "Costa Rica is warm."}
    assert TranscriptRedactor().redact_json(obj).data != obj
    res = r.redact_json(obj)
    assert res.data == obj
    assert res.report["kept"] == 1
    assert TranscriptRedactor().redact_bytes(WARM.encode("utf-8")).report["kept"] == 0


def test_keep_str_is_one_entry_and_blanks_are_ignored() -> None:
    assert TranscriptRedactor(keep="Costa Rica").keep == ("Costa Rica",)
    assert TranscriptRedactor(keep=["", "  ", " Costa Rica "]).keep == ("Costa Rica",)
    assert TranscriptRedactor().keep == ()
    assert red(WARM, keep="Costa Rica").text == WARM
    assert red(WARM, keep=["", " "]).text == red(WARM).text
    assert build(WARM, keep=["", " \t "]).kept == 0


def test_kept_name_links_no_accounts() -> None:
    text = "Hello Costa Rica!\nRun ls /home/crica now.\nCosta Rica is warm."
    reg = build(text)
    kept = build(text, keep=["Costa Rica"])
    assert kept.persons == []
    assert all(a.person is None for a in kept.accounts)
    assert [a.value for a in kept.accounts] == [a.value for a in reg.accounts]
