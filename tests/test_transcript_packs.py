from __future__ import annotations

import dataclasses
import hashlib
import importlib.util
import json
import re
import sys
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType

import pytest
from _timing import cpu_per_call

from piigex.transcript import _packs, capture, formats
from piigex.transcript import lexicon as lx
from piigex.transcript.capture import SelfIdentity
from piigex.transcript.redactor import TranscriptRedactor, _Watch
from piigex.transcript.registry import TOKEN_RE, Registry
from piigex.transcript.segments import Segment, Zone

# All names below are fictional.

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = Path(__file__).parent / "fixtures" / "cue_corpus_expected.txt"
CODES = [p.code for p in _packs.PACKS]
PACKS = {p.code: p for p in _packs.PACKS}


@pytest.fixture(autouse=True)
def no_real_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom() -> SelfIdentity:
        raise AssertionError("tests must not read the real identity")

    monkeypatch.setattr(capture, "read_self_identity", boom)


def seg(text: str, zone: Zone = "conversation") -> Segment:
    return Segment(0, text, zone, (), False, False)


def names(text: str, zone: Zone = "conversation") -> list[str]:
    return [c.name for c in capture.capture([seg(text, zone)]).names]


def red(text: str) -> str:
    return TranscriptRedactor().redact_text(text, format="text").text


def _bare(words: capture.PackWords) -> capture.PackWords:
    empty: frozenset[str] = frozenset()
    return dataclasses.replace(
        words,
        hard=empty,
        dates=empty,
        calendar=empty,
        common=empty,
        ambiguous=empty,
        starters=empty,
    )


def without_words(monkeypatch: pytest.MonkeyPatch, code: str) -> None:
    packs = tuple(_bare(p) if p.code == code else p for p in capture._PACKS)
    monkeypatch.setattr(capture, "_PACKS", packs)


# --- each anchor kind registers the full name ------------------------------------------------

POSITIVE = [
    ("pl", "Nazywam się Anna Kowalska.", "Anna Kowalska"),
    ("pl", "Mam na imię Anna Kowalska.", "Anna Kowalska"),
    ("pl", "Jestem Anna Kowalska.", "Anna Kowalska"),
    ("pl", "Cześć Anna Kowalska!", "Anna Kowalska"),
    ("pl", "Pozdrawiam,\nAnna Kowalska", "Anna Kowalska"),
    ("pl", "Pani Anna Kowalska napisała.", "Anna Kowalska"),
    ("cs", "Jmenuji se Jana Nováková.", "Jana Nováková"),
    ("cs", "Jsem Jana Nováková.", "Jana Nováková"),
    ("cs", "Ahoj Jana Nováková!", "Jana Nováková"),
    ("cs", "S pozdravem\nJana Nováková", "Jana Nováková"),
    ("cs", "Paní Jana Nováková napsala.", "Jana Nováková"),
    ("sv", "Jag heter Sara Lindqvist.", "Sara Lindqvist"),
    ("sv", "Mitt namn är Sara Lindqvist.", "Sara Lindqvist"),
    ("sv", "Jag är Sara Lindqvist.", "Sara Lindqvist"),
    ("sv", "Hej Sara Lindqvist!", "Sara Lindqvist"),
    ("sv", "Med vänliga hälsningar\nSara Lindqvist", "Sara Lindqvist"),
    ("da", "Jeg hedder Mette Nielsen.", "Mette Nielsen"),
    ("da", "Mit navn er Mette Nielsen.", "Mette Nielsen"),
    ("da", "Jeg er Mette Nielsen.", "Mette Nielsen"),
    ("da", "Kære Mette Nielsen,", "Mette Nielsen"),
    ("da", "Med venlig hilsen\nMette Nielsen", "Mette Nielsen"),
    ("nb", "Jeg heter Ingrid Hansen.", "Ingrid Hansen"),
    ("nb", "Navnet mitt er Ingrid Hansen.", "Ingrid Hansen"),
    ("nb", "Jeg er Ingrid Hansen.", "Ingrid Hansen"),
    ("nb", "Kjære Ingrid Hansen,", "Ingrid Hansen"),
    ("nb", "Med vennlig hilsen\nIngrid Hansen", "Ingrid Hansen"),
    ("fi", "Nimeni on Aino Virtanen.", "Aino Virtanen"),
    ("fi", "Olen Aino Virtanen.", "Aino Virtanen"),
    ("fi", "Hei Aino Virtanen!", "Aino Virtanen"),
    ("fi", "Ystävällisin terveisin\nAino Virtanen", "Aino Virtanen"),
    ("ro", "Mă numesc Ioana Popescu.", "Ioana Popescu"),
    ("ro", "Numele meu este Ioana Popescu.", "Ioana Popescu"),
    ("ro", "Sunt Ioana Popescu.", "Ioana Popescu"),
    ("ro", "Bună Ioana Popescu!", "Ioana Popescu"),
    ("ro", "Cu stimă,\nIoana Popescu", "Ioana Popescu"),
    ("ro", "Doamna Ioana Popescu a scris.", "Ioana Popescu"),
    ("ro", "Dna. Ioana Popescu a scris.", "Ioana Popescu"),
    ("tr", "Benim adım Ayşe Yılmaz.", "Ayşe Yılmaz"),
    ("tr", "Adım Ayşe Yılmaz.", "Ayşe Yılmaz"),
    ("tr", "İsmim Ayşe Yılmaz.", "Ayşe Yılmaz"),
    ("tr", "Merhaba Ayşe Yılmaz!", "Ayşe Yılmaz"),
    ("tr", "Saygılarımla,\nAyşe Yılmaz", "Ayşe Yılmaz"),
    ("tr", "Sayın Ayşe Yılmaz yazdı.", "Ayşe Yılmaz"),
]


@pytest.mark.parametrize(("code", "text", "expected"), POSITIVE)
def test_pack_cue_registers_full_name(code: str, text: str, expected: str) -> None:
    (cand,) = capture.capture([seg(text)]).names
    assert cand.name == expected
    assert code in cand.packs


def test_every_language_has_every_anchor_kind() -> None:
    kinds: dict[str, set[str]] = {code: set() for code in CODES}
    for code, text, _ in POSITIVE:
        (cand,) = capture.capture([seg(text)]).names
        kinds[code].add(cand.rule)
    for code in CODES:
        want = {"intro", "weak_intro", "salutation", "signature", "honorific"}
        if not PACKS[code].weak:
            want.discard("weak_intro")
        if not PACKS[code].honorifics:
            want.discard("honorific")
        assert kinds[code] == want, code


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Nazywam sie Anna Kowalska", "Anna Kowalska"),
        ("Mam na imie Anna Kowalska", "Anna Kowalska"),
        ("Czesc Anna Kowalska!", "Anna Kowalska"),
        ("Dzien dobry Anna Kowalska!", "Anna Kowalska"),
        ("Dziekuje Anna Kowalska!", "Anna Kowalska"),
        ("Z powazaniem\nAnna Kowalska", "Anna Kowalska"),
        ("Jmenuju se Jana Nováková", "Jana Nováková"),
        ("Me jmeno je Jana Nováková", "Jana Nováková"),
        ("Dobry den Jana Nováková!", "Jana Nováková"),
        ("Dekuji Jana Nováková!", "Jana Nováková"),
        ("S uctou\nJana Nováková", "Jana Nováková"),
        ("Pani Jana Nováková napsala.", "Jana Nováková"),
        ("Mitt namn ar Sara Lindqvist", "Sara Lindqvist"),
        ("Jag ar Sara Lindqvist", "Sara Lindqvist"),
        ("Hyvaa huomenta Aino Virtanen!", "Aino Virtanen"),
        ("Ystavallisin terveisin\nAino Virtanen", "Aino Virtanen"),
        ("Mina olen Aino Virtanen", "Aino Virtanen"),
        ("Ma numesc Ioana Popescu", "Ioana Popescu"),
        ("Ma cheama Ioana Popescu", "Ioana Popescu"),
        ("Buna ziua Ioana Popescu!", "Ioana Popescu"),
        ("Mulțumesc Ioana Popescu!", "Ioana Popescu"),
        ("Mulţumesc Ioana Popescu!", "Ioana Popescu"),
        ("Multumesc Ioana Popescu!", "Ioana Popescu"),
        ("Bună dimineaţa Ioana Popescu!", "Ioana Popescu"),
        ("Cu stima,\nIoana Popescu", "Ioana Popescu"),
        ("Mulţumesc,\nIoana Popescu", "Ioana Popescu"),
        ("Benim adim Ayşe Yılmaz", "Ayşe Yılmaz"),
        ("Adim Ayşe Yılmaz", "Ayşe Yılmaz"),
        ("Tesekkurler Ayşe Yılmaz!", "Ayşe Yılmaz"),
        ("Gunaydin Ayşe Yılmaz!", "Ayşe Yılmaz"),
        ("Saygilarimla\nAyşe Yılmaz", "Ayşe Yılmaz"),
        ("Sayin Ayşe Yılmaz yazdı.", "Ayşe Yılmaz"),
        ("BENİM ADIM Ayşe Yılmaz", "Ayşe Yılmaz"),
    ],
)
def test_plain_and_cedilla_spellings(text: str, expected: str) -> None:
    assert names(text) == [expected]


# --- false positives -------------------------------------------------------------------------

FALSE_POSITIVES: dict[str, list[str]] = {
    "pl": [
        "Dziękuję Bardzo!",
        "Dziękuję Serdecznie!",
        "Dzięki Wielkie!",
        "Cześć Wszystkim!",
        "Cześć Kochani!",
        "Witaj Świecie!",
        "Dziękuję Pani!",
        "Dzień dobry Państwu!",
        "Dzień dobry Panie!",
        "Witam Serdecznie!",
        "Szanowni Państwo,",
        "Jestem Bardzo Zmęczona.",
        "Jestem Tutaj Teraz.",
        "Jestem Gotowa Teraz.",
        "Pozdrawiam,\nZespół Wsparcia",
        "Z poważaniem,\nDział Obsługi Klienta",
        "Nazywam się Polska",
        "Pani Dyrektor Szkoły przyszła.",
    ],
    "cs": [
        "Děkuji Moc!",
        "Děkuji Mockrát!",
        "Děkuji Pěkně!",
        "Díky Moc!",
        "Děkuji Vám!",
        "Ahoj Světe!",
        "Ahoj Všichni!",
        "Ahoj Lidi!",
        "Zdravím Všechny!",
        "Dobrý den Všem!",
        "Vážení Kolegové,",
        "Jsem Velmi Unavená.",
        "Jsem Tady Teď.",
        "S pozdravem,\nZákaznická Podpora",
        "Jmenuji se Česko",
        "Pan Ředitel Školy přišel.",
    ],
    "sv": [
        "Tack Så Mycket!",
        "Tack Själv!",
        "Tack För Hjälpen!",
        "Tack Sverige!",
        "Hej Världen!",
        "Hej Allihopa!",
        "Hejsan Allihop!",
        "Hej Gänget!",
        "Kära Vänner!",
        "Hej Kollegor!",
        "God morgon Allihopa!",
        "Jag är Väldigt Trött.",
        "Jag är Hemma Idag.",
        "Med vänliga hälsningar,\nKundtjänsten",
        "Jag heter Sverige",
        "Tusen tack Allihopa!",
    ],
    "da": [
        "Kære Allesammen!",
        "Kære Venner!",
        "Kære Kollegaer!",
        "Kære Kunde,",
        "Hej Verden!",
        "Hej Danmark!",
        "Tak Danmark!",
        "Tak Allesammen!",
        "Tak Selv!",
        "Hejsa Allesammen!",
        "Jeg er Meget Træt.",
        "Jeg er Lidt Syg.",
        "Med venlig hilsen,\nKundeservice",
        "Venlig hilsen,\nFirmaet",
        "Jeg hedder Danmark",
        "Mange tak Allesammen!",
    ],
    "nb": [
        "Hei Verden!",
        "Hei Folkens!",
        "Hei Allesammen!",
        "Hei Dere!",
        "Heisann Folkens!",
        "Takk Norge!",
        "Takk Selv!",
        "Takk Folkens!",
        "Kjære Venner!",
        "Kjære Kunde,",
        "Tusen takk Folkens!",
        "Jeg er Veldig Sliten.",
        "Kjære Kolleger!",
        "Med vennlig hilsen,\nKundeservice",
        "Vennlig hilsen,\nSupportavdelingen",
        "Jeg heter Norge",
    ],
    "fi": [
        "Kiitos Paljon!",
        "Kiitos Kovasti!",
        "Kiitos Avusta!",
        "Kiitos Suomi!",
        "Kiitos Teille!",
        "Hei Kaikki!",
        "Hei Maailma!",
        "Hei Kaverit!",
        "Moikka Kaikille!",
        "Terve Kaikille!",
        "Hyvää huomenta Kaikille!",
        "Olen Todella Väsynyt.",
        "Olen Kotona Nyt.",
        "Terveisin,\nAsiakaspalvelu",
        "Ystävällisin terveisin,\nTukitiimi",
        "Nimeni on Suomi",
    ],
    "ro": [
        "Mulțumesc Frumos!",
        "Mulţumesc Frumos!",
        "Multumesc Mult!",
        "Mulțumesc Anticipat!",
        "Mulțumesc Tuturor!",
        "Mulțumesc Dumneavoastră!",
        "Bună Ziua!",
        "Bună Dimineața!",
        "Bună Lume!",
        "Bună Tuturor!",
        "Dragi Prieteni!",
        "Stimate Domnule,",
        "Sunt Foarte Obosită.",
        "Sunt Acasă Acum.",
        "Cu stimă,\nEchipa Suport",
        "Mă numesc România",
        "Domnul Profesor Universitar a venit.",
    ],
    "tr": [
        "Merhaba Dünya!",
        "Merhaba Herkese!",
        "Merhaba Arkadaşlar!",
        "Selam Millet!",
        "Sevgili Arkadaşlar!",
        "Günaydın Herkese!",
        "Selamlar Herkese!",
        "Teşekkürler Hocam!",
        "Teşekkürler Türkiye!",
        "Teşekkürler Sizlere!",
        "Teşekkürler Abi!",
        "İyi günler Efendim!",
        "Saygılarımla,\nMüşteri Hizmetleri",
        "Benim adım Türkiye",
        "Sayın Yetkili,",
        "Sayın Müşterimiz,",
    ],
}

FP_CASES = [(code, line) for code, lines in FALSE_POSITIVES.items() for line in lines]


@pytest.mark.parametrize("code", CODES)
def test_each_language_has_fifteen_false_positive_lines(code: str) -> None:
    assert len(FALSE_POSITIVES[code]) >= 15


@pytest.mark.parametrize(("code", "text"), FP_CASES)
def test_pack_words_stop_false_positive(
    monkeypatch: pytest.MonkeyPatch, code: str, text: str
) -> None:
    assert names(text) == []
    without_words(monkeypatch, code)
    assert names(text) != []


def _calendar_cases() -> Iterator[tuple[str, str]]:
    for p in _packs.PACKS:
        cue = p.strong[0][:1].upper() + p.strong[0][1:]
        for word in p.weekdays + p.months + p.nationalities:
            yield p.code, f"{cue} {word[:1].upper()}{word[1:]}"


@pytest.mark.parametrize(("code", "text"), list(_calendar_cases()))
def test_calendar_word_alone_after_strong_cue(
    monkeypatch: pytest.MonkeyPatch, code: str, text: str
) -> None:
    assert names(text) == []
    # Words the global lexicon already stops ("April", "Mars") stay stopped without the pack.
    word = text.rsplit(" ", 1)[1]
    if names(f"my name is {word}"):
        without_words(monkeypatch, code)
        assert names(text) == [word]


@pytest.mark.parametrize(
    "text",
    [
        "Stayed at the Pan Pacific",
        "Pan Macmillan published it",
        "Montego Bay Jamaica",
        "We met in Bay Ridge.",
        "İlk adım Ankara'da atıldı",
        "Moi, Pierre, je pense",
        "Moi Aussi!",
        "adım adım ilerledik",
        "Merhaba adım Ayşe",
    ],
)
def test_cross_language_lines_register_nothing(text: str) -> None:
    assert names(text) == []


@pytest.mark.parametrize(
    "text", ["Jeg er Dag Hansen.", "Mvh Ingrid", "Merhaba adım Ayşe", "Ayşe Hanım geldi."]
)
def test_documented_limits(text: str) -> None:
    assert names(text) == []


def test_bare_adim_counts_after_punctuation() -> None:
    assert names("Merhaba, adım Ayşe Yılmaz.") == ["Ayşe Yılmaz"]
    assert names("Selam! Adım Ayşe Yılmaz.") == ["Ayşe Yılmaz"]


def test_honorific_pan_needs_two_name_words() -> None:
    assert names("Pan Kowalska przyszedł.") == []
    assert names("Pan Jan Kowalski przyszedł.") == ["Jan Kowalski"]


def test_honorific_after_a_parsed_name_is_still_read() -> None:
    assert names("Pan Jan Kowalski i Pani Anna Nowak przyszli.") == [
        "Jan Kowalski",
        "Anna Nowak",
    ]
    assert names("We stayed at the Pan Pacific with Pani Anna Kowalska yesterday.") == [
        "Anna Kowalska"
    ]
    out = red("Domnul Popescu și Doamna Ioana Popescu au venit.")
    assert "Ioana" not in out
    assert "Popescu" not in out


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "Pan Jan Nowak Pani Anna Kowalska Pan Piotr Wiśniewski",
            ["Jan Nowak", "Anna Kowalska", "Piotr Wiśniewski"],
        ),
        ("Goście: Pan Jan Nowak Pani Anna Kowalska", ["Jan Nowak", "Anna Kowalska"]),
        ("Sayın Ayşe Yılmaz Sayın Deniz Arslan", ["Ayşe Yılmaz", "Deniz Arslan"]),
        ("Domnul Ion Popescu Doamna Ioana Marin", ["Ion Popescu", "Ioana Marin"]),
        (
            "Pan Jan Kowalski i Pani Anna Nowak i Pan Piotr Wiśniewski przyszli.",
            ["Jan Kowalski", "Anna Nowak", "Piotr Wiśniewski"],
        ),
    ],
)
def test_honorific_name_ends_before_the_next_honorific(text: str, expected: list[str]) -> None:
    assert names(text) == expected
    out = red(text)
    for name in expected:
        for word in name.split():
            assert word not in out, (word, out)


@pytest.mark.parametrize(
    ("text", "expected", "out"),
    [
        ("Pan Jan Pan przyszedł.", ["Jan Pan"], "Pan {{PERSON_1}} przyszedł."),
        ("Pani Marta Pani przyszła.", ["Marta Pani"], "Pani {{PERSON_1}} przyszła."),
        ("Domnul Ion Pan a venit.", ["Ion Pan"], "Domnul {{PERSON_1}} a venit."),
        (
            "Pan Jan Nowak Domnul Ion Popescu",
            ["Jan Nowak", "Ion Popescu"],
            "Pan {{PERSON_1}} Domnul {{PERSON_2}}",
        ),
        (
            "Doamna Ioana Marin Pani Anna Kowalska",
            ["Ioana Marin", "Anna Kowalska"],
            "Doamna {{PERSON_1}} Pani {{PERSON_2}}",
        ),
        (
            "Sayın Ayşe Yılmaz Pan Jan Nowak",
            ["Ayşe Yılmaz", "Jan Nowak"],
            "Sayın {{PERSON_1}} Pan {{PERSON_2}}",
        ),
        (
            "Pan Jan Nowak Mr Ion Popescu",
            ["Jan Nowak", "Ion Popescu"],
            "Pan {{PERSON_1}} Mr {{PERSON_2}}",
        ),
        ("Pan Jan Nowak Pani", ["Jan Nowak"], "Pan {{PERSON_1}} Pani"),
    ],
)
def test_honorific_split_on_titles(text: str, expected: list[str], out: str) -> None:
    assert names(text) == expected
    redacted = red(text)
    assert redacted == out
    for name in expected:
        assert name not in redacted
        assert name.split()[0] not in redacted


# Lines the base before the split (459518f) redacted; every name word must stay redacted.
@pytest.mark.parametrize(
    ("text", "out"),
    [
        ("Pan Jan Sig Nowak przyszedł.", "Pan {{PERSON_1}} przyszedł."),
        ("Pan Jan Sr Nowak.", "Pan {{PERSON_1}}."),
        (
            "Domnul Ion Pan Popescu a venit. Popescu a plecat.",
            "Domnul {{PERSON_1}} a venit. {{PERSON_1}} a plecat.",
        ),
        ("Domnul Ion Pan Tadeusz", "Domnul {{PERSON_1}}"),
        (
            "Pani Anna Herr Kowalska przyszła. Anna wyszła.",
            "Pani {{PERSON_1}} przyszła. {{PERSON_1}} wyszła.",
        ),
        (
            "Pan Jan Dr Nowak przyszedł. Jan wyszedł.",
            "Pan {{PERSON_1}} przyszedł. {{PERSON_1}} wyszedł.",
        ),
        ("Domnul Ion Dl. Popescu", "Domnul {{PERSON_1}} Dl. {{PERSON_2}}"),
    ],
)
def test_honorific_split_never_redacts_less(text: str, out: str) -> None:
    assert red(text) == out


def test_title_words_follow_the_honorific_pattern() -> None:
    for title in capture._TITLES_COMPOUND:
        assert capture.HONORIFIC.match(title + " ")
        assert title.split(".")[0] in capture._TITLE_WORDS
    for title in capture._TITLES_DOT:
        assert capture.HONORIFIC.match(title + ". ")
        assert not capture.HONORIFIC.match(title + " ")
        assert title in capture._TITLES_NEED_DOT
    for title in capture._TITLES_OPT_DOT + capture._TITLES_BARE:
        assert capture.HONORIFIC.match(title + " ")
        assert title in capture._TITLE_WORDS
        assert title not in capture._TITLES_NEED_DOT


def test_honorific_split_reads_a_common_word_given_name() -> None:
    # "Ali" is a global common word (PT); a second name word after it makes it a name.
    assert names("Mr Ali Demir came.") == ["Ali Demir"]
    assert names("Sayın Ayşe Yılmaz Sayın Ali Demir") == ["Ayşe Yılmaz", "Ali Demir"]
    out = red("Sayın Ayşe Yılmaz Sayın Ali Demir")
    for word in ("Ayşe", "Yılmaz", "Ali", "Demir"):
        assert word not in out, out


def test_pack_starters_end_strong_intro() -> None:
    assert names("Jag heter Sara Lindqvist Idag behöver jag hjälp") == ["Sara Lindqvist"]
    assert names("Nazywam się Anna Kowalska Dzisiaj mam pytanie") == ["Anna Kowalska"]
    assert names("Benim adım Ayşe Yılmaz Bugün sorum var") == ["Ayşe Yılmaz"]


def test_hard_first_calendar_exception() -> None:
    assert names("Jag heter Maj Lindqvist") == ["Maj Lindqvist"]
    assert names("Jag heter Maj") == []
    assert names("Jag heter Måndag") == []


def test_ambiguous_names_are_never_rejected_by_the_pack() -> None:
    assert names("Jag heter Liv Lindqvist") == ["Liv Lindqvist"]
    assert names("Merhaba Deniz Arslan!") == ["Deniz Arslan"]
    assert names("Hei Onni Virtanen!") == ["Onni Virtanen"]


def test_pack_words_do_not_reach_existing_cues() -> None:
    # "Bardzo" and "Mycket" are pack common words; existing cues keep today's result.
    assert names("Hi Bardzo Mycket!") == ["Bardzo Mycket"]
    assert names("my name is Deniz Arslan") == ["Deniz Arslan"]


def test_tr_suffix_is_cut() -> None:
    assert names("Adım Ayşe Yılmaz'dır") == ["Ayşe Yılmaz"]
    assert names("Merhaba Ayşe’cim!") == ["Ayşe"]
    out = red("Adım Ayşe Yılmaz'dır. Sonra Yılmaz geldi.")
    assert "Yılmaz" not in out
    assert out.startswith("Adım {{PERSON_1}}.")


def test_tr_suffix_word_is_also_redacted_whole() -> None:
    out = red("Adım Ayşe Yılmaz'dır. Sonra Yılmaz'dır geldi.")
    assert out == "Adım {{PERSON_1}}. Sonra {{PERSON_1}} geldi."


def test_tr_suffix_word_with_weak_stem_is_capitalized_only() -> None:
    out = red("Merhaba Deniz'in! deniz'in dalgası. Deniz'in geldi.")
    assert out == "Merhaba {{PERSON_1}}! deniz'in dalgası. {{PERSON_1}} geldi."


def test_tr_suffix_needs_a_two_letter_stem() -> None:
    assert names("Benim adım Ayşe D'arvenne.") == ["Ayşe D'arvenne"]
    out = red("Benim adım Ayşe D'arvenne. D'arvenne geldi.")
    assert out == "Benim adım {{PERSON_1}}. {{PERSON_1}} geldi."


def test_tr_suffix_after_existing_cue() -> None:
    assert names("my name is Ayşe Yılmaz'dır") == ["Ayşe Yılmaz"]
    out = red("my name is Ayşe Yılmaz'dır. Yılmaz geldi.")
    assert out == "my name is {{PERSON_1}}. {{PERSON_1}} geldi."


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Hi Ayşe Yılmaz'ın,", "Hi {{PERSON_1}},"),
        ("I'm Ayşe Yılmaz’nin. Yılmaz geldi.", "I'm {{PERSON_1}}. {{PERSON_1}} geldi."),
        ("Mrs Anna Kowalska'nın. Kowalska gitti.", "Mrs {{PERSON_1}}. {{PERSON_1}} gitti."),
        ("Regards,\nAyşe Yılmaz'dan\n\nYılmaz", "Regards,\n{{PERSON_1}}\n\n{{PERSON_1}}"),
    ],
)
def test_tr_suffix_after_each_existing_cue_kind(text: str, expected: str) -> None:
    assert red(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "my name is Ayşe Yılmaz'dır. See C:\\Users\\Yılmaz'dir\\file",
            "my name is {{PERSON_1}}. See C:\\Users\\{{PERSON_1}}\\file",
        ),
        (
            "my name is Ayşe Yılmaz'dır. cd /home/Yılmaz'dır/src",
            "my name is {{PERSON_1}}. cd /home/{{PERSON_1}}/src",
        ),
        (
            "my name is Ayşe Yılmaz'dır. C:\\Users\\Yılmaz’dır\\file",
            "my name is {{PERSON_1}}. C:\\Users\\{{PERSON_1}}\\file",
        ),
        (
            "Hi Sol Nielsen'dır,\nC:\\Users\\Nielsen’dır\\x",
            "Hi {{PERSON_1}},\nC:\\Users\\{{PERSON_1}}\\x",
        ),
        (
            "my name is Ayşe Yılmaz’dır. Yılmaz'dır geldi.",
            "my name is {{PERSON_1}}. {{PERSON_1}} geldi.",
        ),
        (
            "Dear Ana D'arvenne,\nSee C:\\Users\\D’arvenne’s\\file.txt",
            "Dear {{PERSON_1}},\nSee C:\\Users\\{{PERSON_1}}\\file.txt",
        ),
    ],
)
def test_tr_suffix_in_a_path_is_redacted_whole(text: str, expected: str) -> None:
    assert red(text) == expected


def test_tr_suffix_after_existing_cue_keeps_the_whole_word() -> None:
    out = red("my name is Ayşe Yılmaz'dır. Ayşe Yılmaz'dır geldi. yılmaz'dır gitti.")
    assert out == "my name is {{PERSON_1}}. {{PERSON_1}} geldi. {{PERSON_1}} gitti."


def test_existing_cue_keeps_possessive_and_apostrophe_names() -> None:
    assert names("my name is Ana Ruiz's") == ["Ana Ruiz"]
    assert red("my name is Ana Ruiz's. Ruiz came.") == (
        "my name is {{PERSON_1}}'s. {{PERSON_1}} came."
    )
    assert names("my name is Jo O'Brien") == ["Jo O'Brien"]
    assert red("my name is Jo O'Brien. O'Brien came.") == (
        "my name is {{PERSON_1}}. {{PERSON_1}} came."
    )
    assert names("Hi Marta D'Angelo,") == ["Marta D'Angelo"]
    assert red("Hi Marta D'Angelo,\nD'Angelo came.") == "Hi {{PERSON_1}},\n{{PERSON_1}} came."
    assert names("Dear Ana D'arvenne,") == ["Ana D'arvenne"]


# --- scoping in the registry -----------------------------------------------------------------


def test_existing_cue_keeps_its_aliases() -> None:
    assert names("my name is Deniz Arslan") == ["Deniz Arslan"]
    assert (
        red("my name is Deniz Arslan. deniz mavi.") == "my name is {{PERSON_1}}. {{PERSON_1}} mavi."
    )


def test_pack_person_keeps_pack_words() -> None:
    out = red("Benim adım Deniz Arslan. deniz mavi. Arslan geldi.")
    assert out == "Benim adım {{PERSON_1}}. deniz mavi. {{PERSON_1}} geldi."


@pytest.mark.parametrize(
    "text",
    [
        "my name is Liv Hansen. Jag heter Liv Hansen. Liv kom.",
        "Hi Liv,\nJag heter Liv Lindqvist. Liv kom.",
    ],
)
def test_existing_cue_sight_keeps_single_word_alias(text: str) -> None:
    assert red(text).endswith("{{PERSON_1}} kom.")


def test_pack_only_person_gets_no_alias_for_pack_word() -> None:
    reg = Registry.build([seg("Jag heter Liv Lindqvist. Liv kom.")])
    (p,) = reg.persons
    assert p.packs == frozenset({"sv"})
    assert p.common_like("Liv")
    assert not p.common_like("Lindqvist")
    assert red("Jag heter Liv Lindqvist. Lindqvist kom.") == (
        "Jag heter {{PERSON_1}}. {{PERSON_1}} kom."
    )


def test_seed_folded_into_pack_person_keeps_alias() -> None:
    res = TranscriptRedactor(names=["Dag"]).redact_text(
        "Jag heter Dag Lindqvist. Dag kom.", format="text"
    )
    assert res.text == "Jag heter {{PERSON_1}}. {{PERSON_1}} kom."


def test_mixed_group_has_no_packs() -> None:
    reg = Registry.build([seg("my name is Sara Lindqvist. Jag heter Sara Lindqvist.")])
    (p,) = reg.persons
    assert p.packs == frozenset()


def test_shared_cue_belongs_to_both_packs() -> None:
    (cand,) = capture.capture([seg("Hei Ingrid Hansen,")]).names
    assert cand.packs == frozenset({"nb", "fi"})
    (cand,) = capture.capture([seg("Jeg er Mette Nielsen.")]).names
    assert cand.packs == frozenset({"da", "nb"})


def test_cue_word_of_another_pack_adds_its_words(monkeypatch: pytest.MonkeyPatch) -> None:
    assert names("Tak Dokładnie!") == []
    without_words(monkeypatch, "pl")
    assert names("Tak Dokładnie!") == ["Dokładnie"]


# --- zones -----------------------------------------------------------------------------------


def test_pack_cue_in_machine_zone_registers_nothing() -> None:
    assert names("Jag heter Sara Lindqvist", zone="machine") == []
    assert names("Med vänliga hälsningar\nSara Lindqvist", zone="machine") == []


def test_pack_cue_in_tool_result_registers_nothing() -> None:
    lines = [
        {"type": "user", "message": {"role": "user", "content": "hello"}},
        {
            "type": "user",
            "message": {
                "role": "user",
                "content": [{"type": "tool_result", "content": "Jag heter Sara Lindqvist"}],
            },
        },
    ]
    text = "\n".join(json.dumps(x, ensure_ascii=False) for x in lines) + "\n"
    segments = formats.read_segments(text, "jsonl")
    assert capture.capture(segments).names == []
    res = TranscriptRedactor().redact_text(text, format="jsonl")
    assert "Sara Lindqvist" in res.text


# --- patterns --------------------------------------------------------------------------------

# Taken again in M8.7 (docs/specs/eval-findings.md, D): the sftp and rsync target pattern
# (PATTERNS[30]) now ends at a CRLF line end too.
_EXISTING_SOURCES = "024bb2c63d60303848441e223d3423195c4a75b7abaf020e3df6cba40fcf20db"


def test_existing_pattern_sources_are_unchanged() -> None:
    existing = capture.PATTERNS[:37]
    digest = hashlib.sha256("\n".join(p.pattern for p in existing).encode()).hexdigest()
    assert digest == _EXISTING_SOURCES


def test_new_patterns_are_in_patterns() -> None:
    for pat in (
        capture.PACK_STRONG,
        capture.PACK_WEAK,
        capture.PACK_HONORIFIC,
        capture.PACK_SALUTATION,
        capture._TR_SUFFIX,
    ):
        assert pat in capture.PATTERNS


def _starts(phrase: str, existing: tuple[str, ...]) -> bool:
    k = capture._cue_key(phrase)
    return any(
        k == capture._cue_key(e) or k.startswith(capture._cue_key(e) + " ") for e in existing
    )


@pytest.mark.parametrize(
    ("kind", "existing"),
    [
        ("strong", capture.STRONG_PHRASES),
        ("weak", capture.WEAK_PHRASES),
        ("salutations", capture.SALUTATION_PHRASES),
        ("signoffs", capture.CLOSING_PHRASES),
    ],
)
def test_no_pack_phrase_repeats_an_existing_phrase(kind: str, existing: tuple[str, ...]) -> None:
    for p in _packs.PACKS:
        for phrase in getattr(p, kind):
            assert not _starts(phrase, existing), (p.code, phrase)


def test_no_pack_honorific_is_an_existing_honorific() -> None:
    for p in _packs.PACKS:
        for phrase in p.honorifics:
            assert capture.HONORIFIC.match(phrase + " Ana") is None, phrase


_TEST_NAMES = (  # noqa: SIM905
    "Anna Kowalska Jana Nováková Sara Lindqvist Mette Nielsen Ingrid Hansen Aino Virtanen "
    "Ioana Popescu Ayşe Yılmaz Marta Núñez Ana Ruiz Jo Park Deniz Arslan Pierre"
).split()


def test_pack_sets_never_reject_a_test_name() -> None:
    for p in capture._PACKS:
        for name in _TEST_NAMES:
            k = lx.key(name)
            assert k in p.ambiguous or k not in p.common | p.hard, (p.code, name)


def test_global_lexicon_is_untouched() -> None:
    assert not lx.is_common("Deniz")
    assert not lx.is_common("ilta")
    assert not lx.is_hard_stop("Måndag")


# --- existing behaviour on a corpus ----------------------------------------------------------


def _script(name: str) -> ModuleType:
    module = sys.modules.get(f"_script_{name}")
    if module is None:
        spec = importlib.util.spec_from_file_location(
            f"_script_{name}", ROOT / "scripts" / f"{name}.py"
        )
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
    return module


_TOKEN_NUM = re.compile(r"\{\{([A-Z][A-Z0-9_]*)_\d+\}\}")


def _mask(src: str, out: str) -> set[int]:
    parts = TOKEN_RE.split(out)
    if len(parts) == 1:
        assert src == out
        return set()
    body = "(.+?)".join(re.escape(p) for p in parts)
    m = re.fullmatch(body, src, re.DOTALL)
    assert m is not None, (src, out)
    return {i for g in range(1, len(parts)) for i in range(m.start(g), m.end(g))}


def _pack_cue_in(line: str) -> bool:
    low = capture._lowered(line)
    pats = (capture.PACK_STRONG, capture.PACK_WEAK)
    if any(next(capture._bounded(p, line, low), None) for p in pats):
        return True
    if next(capture._bounded(capture.PACK_HONORIFIC, line, line), None):
        return True
    if capture.PACK_SALUTATION.search(line):
        return True
    return ("signoffs", capture._cue_key(line.strip().rstrip(",.!:"))) in capture._PACK_CUES


def test_corpus_is_large_enough() -> None:
    corpus = _script("gen_cue_corpus").build()
    assert corpus.count("\n") >= 2000
    assert corpus == _script("gen_cue_corpus").build()


def test_corpus_candidates_with_packs_on_and_off() -> None:
    gen = _script("gen_cue_corpus")
    corpus = gen.build()
    on = Counter(gen.names(corpus, packs=True))
    off = Counter(gen.names(corpus, packs=False))
    assert not (off - on)
    extra = on - off
    assert all(c.packs for c in extra.elements())
    assert gen.expected(corpus) == EXPECTED.read_text(encoding="utf-8").splitlines()


def test_corpus_redaction_with_packs_on_and_off(monkeypatch: pytest.MonkeyPatch) -> None:
    corpus = _script("gen_cue_corpus").build()
    on = red(corpus)
    pack_words = {
        lx.key(w)
        for p in Registry.build(formats.read_segments(corpus, "text")).persons
        if p.packs
        for w in p.words
    }
    monkeypatch.setattr(capture, "_PACKS", ())
    off = red(corpus)
    src_lines, on_lines, off_lines = corpus.split("\n"), on.split("\n"), off.split("\n")
    assert len(src_lines) == len(on_lines) == len(off_lines)
    changed = 0
    for src, a, b in zip(src_lines, on_lines, off_lines, strict=True):
        assert _mask(src, b) <= _mask(src, a), src
        if _TOKEN_NUM.sub(r"{{\1}}", a) != _TOKEN_NUM.sub(r"{{\1}}", b):
            changed += 1
            folded = lx.key(src)
            assert _pack_cue_in(src) or any(w in folded for w in pack_words), src
    assert changed > 0


@pytest.mark.parametrize("suffixes", [False, True], ids=["plain", "suffixes"])
def test_corpus_suffix_cut_only_adds_redaction(
    monkeypatch: pytest.MonkeyPatch, suffixes: bool
) -> None:
    corpus = _script("gen_cue_corpus").build(suffixes=suffixes)
    on = red(corpus)
    monkeypatch.setattr(capture, "_CUT_EXISTING", False)
    off = red(corpus)
    src_lines, on_lines, off_lines = corpus.split("\n"), on.split("\n"), off.split("\n")
    assert len(src_lines) == len(on_lines) == len(off_lines)
    grown = 0
    for src, a, b in zip(src_lines, on_lines, off_lines, strict=True):
        before, after = _mask(src, b), _mask(src, a)
        assert before <= after, src
        grown += before != after
    assert (grown > 0) == suffixes


_WATCH_HEAD = r"(?<![^\W_])(?:"
_WATCH_TAIL = r")(?![^\W_])"


def _needles(text: str) -> set[str]:
    pattern = _Watch(Registry.build(formats.read_segments(text, "text"))).persons
    if pattern is None:
        return set()
    src = pattern.pattern
    assert src.startswith(_WATCH_HEAD) and src.endswith(_WATCH_TAIL)
    return set(re.split(r"(?<!\\)\|", src[len(_WATCH_HEAD) : -len(_WATCH_TAIL)]))


def _needles_on_and_off(monkeypatch: pytest.MonkeyPatch, text: str) -> tuple[set[str], set[str]]:
    on = _needles(text)
    with monkeypatch.context() as m:
        m.setattr(capture, "_PACKS", ())
        off = _needles(text)
    return on, off


def test_audit_keeps_needle_of_word_folded_into_pack_person(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    on, off = _needles_on_and_off(
        monkeypatch, "Hi Arslan,\nhow are you\n\nBenim adım Deniz Arslan."
    )
    assert "Arslan" in off
    assert off <= on


def test_corpus_audit_needles_with_packs_on_and_off(monkeypatch: pytest.MonkeyPatch) -> None:
    on, off = _needles_on_and_off(monkeypatch, _script("gen_cue_corpus").build())
    assert off
    assert off <= on


def test_repeated_pack_signoff_gives_a_candidate_each_time() -> None:
    text = "Mvh\nSara Lindqvist\n\nTack.\n\nMvh\nSara Lindqvist\n\nHej"
    found = [c for c in capture.capture([seg(text)]).names if c.rule == "signature"]
    assert [c.name for c in found] == ["Sara Lindqvist", "Sara Lindqvist"]
    assert found[0].order < found[1].order
    assert all(c.packs for c in found)


# --- cost ------------------------------------------------------------------------------------

_ADVERSARIAL = [
    "jag heter Sara " + "Lindqvist " * 10_000,
    "Pan " * 12_500,
    "Hej " * 12_500,
    "Mvh\n" * 12_500,
    "benim adım " * 5_000,
    "xolen " * 10_000,
    "Adım " * 12_500,
    "Ayşe" + "'a" * 25_000,
    "Pan Ab Pani Ab " * 6_250,
    "Sayın " * 12_500,
    "Pan Jan Pan " * 8_333,
    "Domnul Ion Pan " * 6_250,
    "Pan Jan Domnul Ion " * 5_000,
]


@pytest.mark.parametrize("text", _ADVERSARIAL, ids=lambda t: t[:12])
def test_pack_pass_is_fast_on_adversarial_input(text: str) -> None:
    assert cpu_per_call(capture.capture, [seg(text)]) < 1.0


def test_repeated_pack_honorific_gives_a_candidate_each_time() -> None:
    text = "Domnul Ion Popescu a venit.\nPan Jan Nowak.\nDomnul Ion Popescu a venit."
    found = [c for c in capture.capture([seg(text)]).names if c.rule == "honorific"]
    assert [c.name for c in found] == ["Ion Popescu", "Jan Nowak", "Ion Popescu"]
    assert found[0].order < found[1].order < found[2].order
