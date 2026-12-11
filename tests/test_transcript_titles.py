from __future__ import annotations

import json
import time
from typing import Any

import pytest

from piigex.transcript import _packs, capture
from piigex.transcript import lexicon as lx
from piigex.transcript.capture import SelfIdentity
from piigex.transcript.redactor import TranscriptRedactor, TranscriptResult
from piigex.transcript.segments import Segment

# All names below are fictional.

FORMATS = ["text", "json", "claude"]


@pytest.fixture(autouse=True)
def no_real_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom() -> SelfIdentity:
        raise AssertionError("tests must not read the real identity")

    monkeypatch.setattr(capture, "read_self_identity", boom)


def _as_format(messages: list[str], fmt: str) -> str:
    if fmt == "text":
        return "\n".join(messages)
    if fmt == "json":
        return json.dumps([{"role": "user", "content": m} for m in messages], ensure_ascii=False)
    if fmt == "jsonl":
        return "\n".join(
            json.dumps({"role": "user", "content": m}, ensure_ascii=False) for m in messages
        )
    return "\n".join(
        json.dumps({"type": "user", "message": {"role": "user", "content": m}}, ensure_ascii=False)
        for m in messages
    )


def _contents(output: str, fmt: str) -> list[str]:
    if fmt == "text":
        return output.split("\n")
    if fmt == "json":
        return [m["content"] for m in json.loads(output)]
    if fmt == "jsonl":
        return [json.loads(line)["content"] for line in output.split("\n")]
    return [json.loads(line)["message"]["content"] for line in output.split("\n")]


def _red(text: str, fmt: str, **kwargs: Any) -> TranscriptResult:
    src = _as_format(text.split("\n"), fmt)
    return TranscriptRedactor(**kwargs).redact_text(src, format="jsonl" if fmt == "claude" else fmt)  # type: ignore[arg-type]


def _check(text: str, fmt: str, expected: str, values: list[str], **kwargs: Any) -> None:
    result = _red(text, fmt, **kwargs)
    assert "\n".join(_contents(result.text, fmt)) == expected.replace("{{P", "{{PERSON_")
    persons = [
        (k, t["value"]) for k, t in result.token_map["tokens"].items() if t["kind"] == "person"
    ]
    assert [v for _, v in persons] == values
    assert [k for k, _ in persons] == [f"{{{{PERSON_{i}}}}}" for i in range(1, len(values) + 1)]


# --- M7.17: titles that are not people ------------------------------------------------------


def test_core_titles_are_no_pack_name() -> None:
    names = {"Pan", "Pani", "Paní", "Sayın", "Sayin", "Dona", "Don", "Doña"}
    assert not lx.CORE_TITLES & names
    for p in _packs.PACKS:
        listed = {lx.key(w) for w in p.ambiguous}
        assert not {lx.key(t) for t in lx.CORE_TITLES} & listed
    assert not {lx.key(t) for t in lx.CORE_TITLES} & {lx.key(w) for w in lx.AMBIGUOUS_NAMES}


@pytest.mark.parametrize(
    ("words", "expected"),
    [
        (("Mr",), True),
        (("Mr.",), True),
        (("Frau", "Dr"), True),
        (("Prof.", "Dr."), True),
        (("Domnul",), True),
        (("Mr", "Popescu"), False),
        (("Pan",), False),
        (("Doña",), False),
        (("Sayın",), False),
        (("Sig",), False),
        (("Sig.",), False),
        (("Dr", "Sig"), False),
        (("mr",), False),
        (("MR",), False),
    ],
)
def test_title_only(words: tuple[str, ...], expected: bool) -> None:
    assert lx.is_title_only(words) is expected


_RUBRIC = [
    {"role": "user", "content": "Dear Mr. Popescu,\nthanks"},
    {"role": "assistant", "content": "Mr Popescu will call. Mr Ion too."},
]
_RUBRIC_OUT = ["Dear Mr. {{PERSON_1}},\nthanks", "Mr {{PERSON_1}} will call. Mr {{PERSON_2}} too."]


@pytest.mark.parametrize(
    ("src", "fmt"),
    [
        (json.dumps(_RUBRIC), "json"),
        ("\n".join(json.dumps(m) for m in _RUBRIC), "jsonl"),
        ("\n".join(json.dumps({"type": m["role"], "message": m}) for m in _RUBRIC), "jsonl"),
        ("\n".join(m["content"] for m in _RUBRIC), "text"),
    ],
)
def test_dotted_title_after_greeting_is_no_person(src: str, fmt: str) -> None:
    result = TranscriptRedactor().redact_text(src, format=fmt)  # type: ignore[arg-type]
    tokens = result.token_map["tokens"]
    assert {k: t["value"] for k, t in tokens.items()} == {
        "{{PERSON_1}}": "Popescu",
        "{{PERSON_2}}": "Ion",
    }
    if fmt == "text":
        assert result.text == "\n".join(_RUBRIC_OUT)
    else:
        rows = (
            json.loads(result.text)
            if fmt == "json"
            else [json.loads(line) for line in result.text.split("\n")]
        )
        assert [r.get("message", r)["content"] for r in rows] == _RUBRIC_OUT


@pytest.mark.parametrize("fmt", FORMATS)
def test_title_of_a_longer_name_is_no_alias(fmt: str) -> None:
    _check(
        "Dear Mr Popescu,\nMr Popescu called. Mr Ion too.",
        fmt,
        "Dear {{P1}},\n{{P1}} called. Mr {{P2}} too.",
        ["Mr Popescu", "Ion"],
    )


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize("name", ["Sir", "Dr", "Mr"])
def test_named_title_still_registers(fmt: str, name: str) -> None:
    _check(f"{name} called.", fmt, "{{P1}} called.", [name], names=[name])


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize(
    ("text", "names", "expected", "values"),
    [
        (
            "Mr Popescu called. Popescu agreed. Mr Ion too. Mr too.",
            ["Mr Popescu"],
            "{{P1}} called. {{P1}} agreed. {{P1}} {{P2}} too. {{P1}} too.",
            ["Mr Popescu", "Ion"],
        ),
        (
            "Dr Ana Ruiz called. Dr too.",
            ["Dr Ana Ruiz"],
            "{{P1}} called. {{P1}} too.",
            ["Dr Ana Ruiz"],
        ),
        ("Sig called. Hansen too.", ["Sig Hansen"], "{{P1}} called. {{P1}} too.", ["Sig Hansen"]),
    ],
)
def test_named_title_name_keeps_every_alias(
    fmt: str, text: str, names: list[str], expected: str, values: list[str]
) -> None:
    # A seed keeps the aliases it has on dev, the title that leads it included.
    _check(text, fmt, expected, values, names=names)


# "Sig" is a given name (Sigurd, Sigrid), so it is no core title and every probe gives dev's
# output, including the over-redaction of the Italian "Sig." before a surname.
_SIG_PROBES = [
    ("Hello Sig,\nSig called.", "Hello {{P1}},\n{{P1}} called.", ["Sig"]),
    ("Hej Sig,", "Hej {{P1}},", ["Sig"]),
    ("Hallo Sig,", "Hallo {{P1}},", ["Sig"]),
    ("Ciao Sig,", "Ciao {{P1}},", ["Sig"]),
    ("Hola Sig,", "Hola {{P1}},", ["Sig"]),
    ("Hi Sig!", "Hi {{P1}}!", ["Sig"]),
    ("Thanks Sig!", "Thanks {{P1}}!", ["Sig"]),
    (
        "sig@Sigs-MacBook-Pro ~ %\nSig ran it.",
        "{{USER_1}}@{{HOST_1}} ~ %\n{{P1}} ran it.",
        ["Sig"],
    ),
    (
        "My name is Sig Hansen.\nSig called later.",
        "My name is {{P1}}.\n{{P1}} called later.",
        ["Sig Hansen"],
    ),
    ("I'm Sig Hansen\nSig called.", "I'm {{P1}}\n{{P1}} called.", ["Sig Hansen"]),
    ("Dear Sig Hansen,\nSig called.", "Dear {{P1}},\n{{P1}} called.", ["Sig Hansen"]),
    ("Dear Dr Sig,\nSig called.", "Dear {{P1}},\n{{P1}} called.", ["Dr Sig"]),
    (
        "Caro Sig. Popescu,\nSig. Popescu ha chiamato.",
        "Caro {{P1}}. {{P2}},\n{{P1}}. {{P2}} ha chiamato.",
        ["Sig", "Popescu"],
    ),
]


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize(("text", "expected", "values"), _SIG_PROBES)
def test_sig_is_a_given_name(fmt: str, text: str, expected: str, values: list[str]) -> None:
    _check(text, fmt, expected, values)


# A sign-off reads the next line of the same message, so these are plain text only.
@pytest.mark.parametrize("closing", ["Regards", "Cheers"])
def test_sig_after_a_sign_off_is_a_name(closing: str) -> None:
    _check(f"{closing},\nSig", "text", f"{closing},\n{{{{P1}}}}", ["Sig"])


# Parity with dev: each probe below gives dev's output and map with every person whose words
# are all core titles removed and the other tokens renumbered. A title that led a longer name
# ("Mr Rose") is no alias on its own either, so a later "Mr Popescu" keeps its "Mr".
@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize(
    ("greeting", "title", "surname", "values"),
    [
        ("Dear", "Mr.", "Popescu", None),
        ("Dear", "Mrs.", "Marin", None),
        ("Hi", "Ms.", "Marin", None),
        ("Hello", "Dr.", "Marin", None),
        ("Dear", "Prof.", "Marin", None),
        ("Hola", "Sra.", "Marin", None),
        ("Dear", "Mr", "Popescu", ["Mr Popescu"]),
        ("Dragă", "Dl.", "Popescu", None),
        ("Dragă", "Dna.", "Marin", None),
    ],
)
def test_salutation_before_title_parity(
    fmt: str, greeting: str, title: str, surname: str, values: list[str] | None
) -> None:
    first = "Ion" if surname == "Popescu" else "Ioana"
    text = f"{first} {surname} sent the file.\n{greeting} {title} {surname}, thanks.\n"
    text += f"{title} {surname} will call."
    if values is None:
        expected = f"{first} {{{{P1}}}} sent the file.\n{greeting} {title} {{{{P1}}}}, thanks.\n"
        expected += f"{title} {{{{P1}}}} will call."
        _check(text, fmt, expected, [surname])
    else:
        expected = f"{first} {{{{P1}}}} sent the file.\n{greeting} {{{{P1}}}}, thanks.\n"
        expected += "{{P1}} will call."
        _check(text, fmt, expected, values)


_GREETING_PROBES = [
    ("Dear Pan Kowalski,\nKowalski called.", "Dear {{P1}},\n{{P1}} called.", ["Pan Kowalski"]),
    ("Dear Pani Kowalska,", "Dear {{P1}},", ["Pani Kowalska"]),
    ("Hi Pan Wei,\nWei called.", "Hi {{P1}},\n{{P1}} called.", ["Pan Wei"]),
    ("Hej Pan Nowak,", "Hej {{P1}},", ["Pan Nowak"]),
    ("Dear Mr Rose,\nMr Rose called.", "Dear {{P1}},\n{{P1}} called.", ["Mr Rose"]),
    ("Hi Dr Young,\nDr Young called.", "Hi {{P1}},\n{{P1}} called.", ["Dr Young"]),
    ("Dear Mrs Rose,\nRose called.", "Dear {{P1}},\nRose called.", ["Mrs Rose"]),
    ("Dragă Domnul Popescu,", "Dragă Domnul {{P1}},", ["Popescu"]),
    ("Merhaba Sayın Yılmaz,", "Merhaba Sayın {{P1}},", ["Yılmaz"]),
    ("Merhaba Sayın Ayşe Yılmaz,", "Merhaba Sayın {{P1}},", ["Ayşe Yılmaz"]),
    ("Cześć Pani Anna Kowalska,", "Cześć Pani {{P1}},", ["Anna Kowalska"]),
    ("Ahoj Paní Jana Nováková,", "Ahoj Paní {{P1}},", ["Jana Nováková"]),
    ("Hi Pan,", "Hi {{P1}},", ["Pan"]),
    ("Hej Pan,", "Hej {{P1}},", ["Pan"]),
    ("Dear Pani,\nPani called.", "Dear {{P1}},\n{{P1}} called.", ["Pani"]),
    ("Hi Pan,\nPan called.", "Hi {{P1}},\n{{P1}} called.", ["Pan"]),
    ("Thanks Pan!\nPan called.", "Thanks {{P1}}!\n{{P1}} called.", ["Pan"]),
    ("Hej Pan,\nPan called.", "Hej {{P1}},\n{{P1}} called.", ["Pan"]),
    ("Hi Sayin,\nSayin called.", "Hi {{P1}},\n{{P1}} called.", ["Sayin"]),
    ("Hi Pan.\nPan called.", "Hi {{P1}}.\n{{P1}} called.", ["Pan"]),
    ("Dear Pani.\nPani called.", "Dear {{P1}}.\n{{P1}} called.", ["Pani"]),
    ("Hi Pan Pan,", "Hi {{P1}},", ["Pan Pan"]),
    (
        "Dear Pan Kowalski,\nPan Tadeusz called.",
        "Dear {{P1}},\n{{P1}} Tadeusz called.",
        ["Pan Kowalski"],
    ),
    ("Dear Mr. Popescu, thanks.", "Dear Mr. {{P1}}, thanks.", ["Popescu"]),
    ("Dear Mr,\nMr Popescu called.", "Dear Mr,\nMr {{P1}} called.", ["Popescu"]),
    ("Hi Dr,", "Hi Dr,", []),
    ("Hi Doña,", "Hi {{P1}},", ["Doña"]),
    ("Hi Frau,", "Hi Frau,", []),
    ("Dear Mr,", "Dear Mr,", []),
    ("Merhaba Sayın,", "Merhaba Sayın,", []),
    (
        "Dear Prof. Dr. Ana Ruiz,\nDr. Marin called.",
        "Dear Prof. Dr. {{P1}},\nDr. {{P2}} called.",
        ["Ana Ruiz", "Marin"],
    ),
    ("Hallo Frau Dr. Marin,", "Hallo Frau Dr. {{P1}},", ["Marin"]),
    (
        "Dear Mr Rose,\nMr Popescu called.",
        "Dear {{P1}},\nMr {{P2}} called.",
        ["Mr Rose", "Popescu"],
    ),
    ("Dear Sayın Yılmaz,", "Dear {{P1}},", ["Sayın Yılmaz"]),
    ("Dear Domnul Popescu,", "Dear {{P1}},", ["Domnul Popescu"]),
    ("Dear Mr. Rose,\nMr. Rose called.", "Dear Mr. Rose,\nMr. Rose called.", []),
    ("Mr Pan called.", "Mr {{P1}} called.", ["Pan"]),
    ("Hi Pan. How are you?", "Hi {{P1}}. How are you?", ["Pan"]),
    ("Dear Mr\nPopescu,", "Dear Mr\nPopescu,", []),
    (
        "Dear Mr. Popescu,\nthanks\nMr Popescu will call. Mr Ion too.",
        "Dear Mr. {{P1}},\nthanks\nMr {{P1}} will call. Mr {{P2}} too.",
        ["Popescu", "Ion"],
    ),
    ("Hi Dr.,\nDr. Marin called.", "Hi Dr.,\nDr. {{P1}} called.", ["Marin"]),
    ("Hallo Frau,\nFrau Marin called.", "Hallo Frau,\nFrau {{P1}} called.", ["Marin"]),
    ("Hola Sr.,\ngracias", "Hola Sr.,\ngracias", []),
    ("Bonjour Mme,\nmerci", "Bonjour Mme,\nmerci", []),
    ("Hi Domnul,", "Hi Domnul,", []),
    ("Hi Dona,\nDona called.", "Hi {{P1}},\n{{P1}} called.", ["Dona"]),
    ("Hi Sayın,", "Hi {{P1}},", ["Sayın"]),
]


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize(("text", "expected", "values"), _GREETING_PROBES)
def test_greeting_before_title_parity(
    fmt: str, text: str, expected: str, values: list[str]
) -> None:
    _check(text, fmt, expected, values)


@pytest.mark.parametrize("fmt", FORMATS)
def test_greeting_with_title_keeps_unspread_alias_warning(fmt: str) -> None:
    result = _red("Dear Mrs Rose,\nRose called.", fmt)
    assert result.report["audit"]["warning_kinds"] == {"unspread_alias": 1}


# A word that is a title elsewhere ("Pan", "Dona", "Sayin", "Frau") stays an ordinary name
# word wherever no greeting or honorific read it as a title, as on dev.
_NAME_WORD_PROBES: list[tuple[str, tuple[str, ...], str, list[str]]] = [
    (
        "My name is Pan Wei.\nPan called. Mr Pan agreed.",
        (),
        "My name is {{P1}}.\n{{P1}} called. Mr {{P1}} agreed.",
        ["Pan Wei"],
    ),
    ("I'm Dona Marin.\nDona called.", (), "I'm {{P1}}.\n{{P1}} called.", ["Dona Marin"]),
    ("My name is Ana Pani.\nPani called.", (), "My name is {{P1}}.\n{{P1}} called.", ["Ana Pani"]),
    (
        "My name is Deniz Sayin.\nSayin called.",
        (),
        "My name is {{P1}}.\n{{P1}} called.",
        ["Deniz Sayin"],
    ),
    ("My name is Ion Frau.\nFrau called.", (), "My name is {{P1}}.\n{{P1}} called.", ["Ion Frau"]),
    ("My name is Pan.", (), "My name is {{P1}}.", ["Pan"]),
    ("My name is Dona.", (), "My name is {{P1}}.", ["Dona"]),
    (
        "Author: Pan Wei <pan@example.com>\nPan pushed.",
        (),
        "Author: {{P1}} <{{EMAIL_1}}>\n{{P1}} pushed.",
        ["Pan Wei"],
    ),
    (
        'git config user.name "Dona Ruiz"\nDona pushed.',
        (),
        'git config user.name "{{P1}}"\n{{P1}} pushed.',
        ["Dona Ruiz"],
    ),
    ("Pan called.", ("Pan Wei",), "{{P1}} called.", ["Pan Wei"]),
    ("Dona called.", ("Dona Marin",), "{{P1}} called.", ["Dona Marin"]),
    ("Hi Pan Wei,\nPan agreed.", (), "Hi {{P1}},\n{{P1}} agreed.", ["Pan Wei"]),
    ("Pan called.", ("Pan",), "{{P1}} called.", ["Pan"]),
    ("Sir called. Dr called.", ("Sir",), "{{P1}} called. Dr called.", ["Sir"]),
    ("Sir called. Dr called.", ("Dr",), "Sir called. {{P1}} called.", ["Dr"]),
]


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize(("text", "names", "expected", "values"), _NAME_WORD_PROBES)
def test_title_words_elsewhere_stay_names(
    fmt: str, text: str, names: tuple[str, ...], expected: str, values: list[str]
) -> None:
    _check(text, fmt, expected, values, names=names)


# --- M7.14: pl and cs greetings with a title and one surname --------------------------------


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize(
    ("greeting", "name", "verb"),
    [
        ("Cześć Pani", "Kowalska", "dzwoniła"),
        ("Dzień dobry Panie", "Nowak", "dzwonił"),
        ("Dzień dobry, Panie", "Nowak", "dzwonił"),
        ("Szanowna Pani", "Kowalska", "dzwoniła"),
        ("Szanowny Panie", "Nowak", "dzwonił"),
        ("Ahoj Paní", "Nováková", "volala"),
        ("Dobrý den, pane", "Novák", "volal"),
        ("Cześć Pani", "Róża", "dzwoniła"),
        ("Cześć PANI", "Kowalska", "dzwoniła"),
    ],
)
def test_pack_greeting_title_and_surname(fmt: str, greeting: str, name: str, verb: str) -> None:
    _check(
        f"{greeting} {name},\n{name} {verb}.",
        fmt,
        f"{greeting} {{{{P1}}}},\n{{{{P1}}}} {verb}.",
        [name],
    )


@pytest.mark.parametrize("end", ["!", ".", "", " ,", "\nKowalska dzwoniła."])
def test_pack_greeting_title_surname_endings(end: str) -> None:
    text = f"Cześć Pani Kowalska{end}"
    want = text.replace("Kowalska", "{{P1}}")
    _check(text, "text", want, ["Kowalska"])


@pytest.mark.parametrize(
    "text",
    [
        "Dziękuję Pani!",
        "Cześć Pani!",
        "Cześć Pani Doktor,",
        "Szanowny Panie Dyrektorze,",
        "Szanowny Panie Prezesie,",
        "Vážený pane doktore,",
        "Cześć Pani kowalska,",
        "Cześć Pani Kowalska i Jan",
        "Cześć Pani Styczeń,",
        "Cześć Pani Polska,",
        "Cześć Pani Wszystkim,",
        "Ahoj Paní Všem!",
        "Dobrý den, pane Leden,",
        "Witam Pana Nowak,",
        "Szanowna Pani Senator,\nsenator i Senator Nowak przyszli.",
        "Dobrý den, paní Praha.",
        "Cześć Pani Warszawa.",
        "Cześć Pan Bóg.",
        "Cześć Pani Dyrektor,",
        "Szanowna Pani Prezes,",
    ],
)
@pytest.mark.parametrize("fmt", FORMATS)
def test_pack_greeting_title_registers_nothing(fmt: str, text: str) -> None:
    _check(text, fmt, text, [])


def _split(text: str) -> list[str]:
    return text.split()


_PL_TITLE_STOPS = _split(
    """
    doktor doktorze doktorko profesor profesorze mecenas mecenasie dyrektorze dyrektorko
    prezesie kierownik kierowniku kierowniczko minister ministrze redaktor redaktorze
    inżynierze magister kapitanie komisarzu władzo sędzio pośle poseł premierze prezydent
    prezydencie rektorze dziekan dziekanie marszałku szefie szefowo kolego koleżanko kochana
    kochany boże jezu ordynatorze sierżancie starosto burmistrzu wójcie księże siostro bracie
    rektor senator senatorze marszałek burmistrz sędzia premier inżynier psycholog trener
    trenerze generale pułkowniku ambasadorze konsulu wojewodo inspektorze sołtysie radny radna
    przewodniczący przewodnicząca mistrzu kierowco sąsiedzie sąsiadko bóg warszawa kraków
    praha brno
    doktorka profesorka mecenaska dyrektorka prezeska kierowniczka ministra redaktorka
    inżynierka kapitanka komisarka sędzina posłanka prezydentka rektorka dziekanka szefowa
    koleżanka ordynatorka burmistrzyni senatorka trenerka ambasadorka inspektorka sąsiadka
"""
)
_CS_TITLE_STOPS = _split(
    """
    doktor doktore doktorko profesore profesorko inženýre inženýrko magistře řediteli
    ředitelko předsedo kolego bože prezidente ministře starosto primátore hejtmane poslanče
    senátore rektore děkane docente mistře šéfe šéfová vrchní kamaráde učiteli učitelko
    faráři otče
"""
)


@pytest.mark.parametrize(
    "text",
    [f"Cześć Panie {w.capitalize()}," for w in _PL_TITLE_STOPS]
    + [f"Dobrý den, pane {w.capitalize()}," for w in _CS_TITLE_STOPS],
)
def test_pack_greeting_title_before_a_role_registers_nothing(text: str) -> None:
    _check(text, "text", text, [])


@pytest.mark.parametrize("fmt", FORMATS)
def test_pack_greeting_title_before_two_names_keeps_its_output(fmt: str) -> None:
    _check("Cześć Pani Anna Kowalska,", fmt, "Cześć Pani {{P1}},", ["Anna Kowalska"])


def test_pack_greeting_title_polish_vocative_given_name_is_its_own_word() -> None:
    _check(
        "Cześć Pani Basiu,\nBasia dzwoniła.",
        "text",
        "Cześć Pani {{P1}},\nBasia dzwoniła.",
        ["Basiu"],
    )


def test_pack_greeting_title_vocative_surname_is_its_own_word() -> None:
    _check(
        "Dobrý den, pane Nováku,\nNovák volal.",
        "text",
        "Dobrý den, pane {{P1}},\nNovák volal.",
        ["Nováku"],
    )


def test_pack_greeting_title_needs_the_packs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(capture, "_PACKS", ())
    _check("Cześć Pani Kowalska,", "text", "Cześć Pani Kowalska,", [])


def test_pack_greeting_title_after_another_language_keeps_its_output() -> None:
    _check("Hi Pani Kowalska,", "text", "Hi {{P1}},", ["Pani Kowalska"])


# --- M7.20: greetings after a speaker label -------------------------------------------------

_LABELS = [
    "User: ",
    "Human: ",
    "AI: ",
    "Claude: ",
    "ChatGPT: ",
    "Speaker 1: ",
    "Marta Núñez: ",
    "**Assistant:** ",
    "[10:42] Marta: ",
    "[10:42] **User:**   ",
]

_LABELLED_ROWS = [
    ("Dear Ion Popescu,\nIon Popescu called.", "Dear {{P1}},\n{{P1}} called.", ["Ion Popescu"]),
    ("Hi Ion,\nIon called.", "Hi {{P1}},\n{{P1}} called.", ["Ion"]),
    ("Dear Ana Ruiz,\nAna Ruiz called.", "Dear {{P1}},\n{{P1}} called.", ["Ana Ruiz"]),
    (
        "Cześć Pani Kowalska,\nKowalska dzwoniła.",
        "Cześć Pani {{P1}},\n{{P1}} dzwoniła.",
        ["Kowalska"],
    ),
    ("Dear Ion Popescu,\nthanks", "Dear {{P1}},\nthanks", ["Ion Popescu"]),
]


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize("label", _LABELS)
@pytest.mark.parametrize(("text", "expected", "values"), _LABELLED_ROWS)
def test_greeting_after_a_label_registers_the_name(
    fmt: str, label: str, text: str, expected: str, values: list[str]
) -> None:
    _check(label + text, fmt, label + expected, values)
    assert _red(label + text, fmt).report["audit"]["failures"] == 0


@pytest.mark.parametrize("fmt", FORMATS)
def test_intent_rows_after_a_label(fmt: str) -> None:
    _check("User: Dear Ion Popescu,\nthanks", fmt, "User: Dear {{P1}},\nthanks", ["Ion Popescu"])
    _check("User: Hi Ion,\nIon called.", fmt, "User: Hi {{P1}},\n{{P1}} called.", ["Ion"])
    _check("**Assistant:** Dear Ana Ruiz,", fmt, "**Assistant:** Dear {{P1}},", ["Ana Ruiz"])
    _check(
        "[10:42] Ana: Cześć Pani Kowalska,",
        fmt,
        "[10:42] Ana: Cześć Pani {{P1}},",
        ["Kowalska"],
    )


def test_name_label_keeps_its_label_handling() -> None:
    _check("Marta Núñez: Hi Ion,", "text", "Marta Núñez: Hi {{P1}},", ["Ion"])
    _check(
        "Marta Núñez: Hi Ion,\nUser: ok\nMarta Núñez: Ion called.",
        "text",
        "{{P1}}: Hi {{P2}},\nUser: ok\n{{P1}}: {{P2}} called.",
        ["Marta Núñez", "Ion"],
    )


_ASSISTANTS = ["Perplexity", "Cursor", "Qwen"]


@pytest.mark.parametrize("name", _ASSISTANTS)
def test_assistant_names_are_role_labels(name: str) -> None:
    assert lx.is_role_label(name)
    assert lx.is_role_label(name.lower())


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize("name", _ASSISTANTS)
@pytest.mark.parametrize("lead", ["User: ", ""])
def test_greeting_to_an_assistant_keeps_its_labels(fmt: str, name: str, lead: str) -> None:
    text = f"{lead}Hi {name},\n{name}: sure\nUser: ok\n{name}: bye"
    _check(text, fmt, text, [])


@pytest.mark.parametrize("name", _ASSISTANTS)
def test_assistant_label_alone_registers_nothing(name: str) -> None:
    text = f"User: hello\n{name}: sure\nUser: ok\n{name}: bye"
    _check(text, "text", text, [])


def test_assistant_name_in_a_longer_name_still_registers() -> None:
    _check(
        "Hi Qwen Popescu,\nQwen Popescu called.",
        "text",
        "Hi {{P1}},\n{{P1}} called.",
        ["Qwen Popescu"],
    )


# Assistant names that people also have are no role labels (product owner, review round
# 1), and the match is casefold() only, so an accented spelling is a name.
@pytest.mark.parametrize("name", ["Pi", "Bing", "Siri", "Alexa", "Jarvis", "Bard", "Bård", "Qwén"])
def test_people_named_like_assistants_are_no_role_labels(name: str) -> None:
    assert not lx.is_role_label(name)


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize(
    ("text", "expected", "values"),
    [
        ("Hi Siri,\nSiri called.", "Hi {{P1}},\n{{P1}} called.", ["Siri"]),
        ("Hei Bård,\nBård ringte.", "Hei {{P1}},\n{{P1}} ringte.", ["Bård"]),
        ("Hi Alexa,", "Hi {{P1}},", ["Alexa"]),
        ("Hej Siri,", "Hej {{P1}},", ["Siri"]),
        ("Hi Bard,\nBard called.", "Hi {{P1}},\n{{P1}} called.", ["Bard"]),
        ("Hi Pi,", "Hi {{P1}},", ["Pi"]),
        ("Hi Bing,", "Hi {{P1}},", ["Bing"]),
        ("Hi Jarvis,", "Hi {{P1}},", ["Jarvis"]),
        ("Hi Qwén,", "Hi {{P1}},", ["Qwén"]),
        ("Hi Siri Hansen,\nSiri Hansen called.", "Hi {{P1}},\n{{P1}} called.", ["Siri Hansen"]),
        (
            "Cześć Pani Siri,\nSiri dzwoniła.",
            "Cześć Pani {{P1}},\n{{P1}} dzwoniła.",
            ["Siri"],
        ),
        ("Dzień dobry Panie Bard,", "Dzień dobry Panie {{P1}},", ["Bard"]),
        ("Cześć Pani Alexa,", "Cześć Pani {{P1}},", ["Alexa"]),
    ],
)
def test_people_named_like_assistants_keep_dev_output(
    fmt: str, text: str, expected: str, values: list[str]
) -> None:
    _check(text, fmt, expected, values)


def test_label_named_like_an_assistant_keeps_dev_output() -> None:
    _check(
        "Siri: hello\nUser: hi\nSiri: bye",
        "text",
        "{{P1}}: hello\nUser: hi\n{{P1}}: bye",
        ["Siri"],
    )


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize(
    "text",
    [
        "Note: Dear reader,",
        "Error: Hi there,",
        "TODO: Hello World,",
        "Subject: Hi team,",
        "src/app.py: Hi Ion,",
        "ana@example.com: Hi Ion,",
        "key=value: Hi Ion,",
        "One Two Three Four: Hi Ion,",
        "> User: Hi Ion,",
        "- name: Hi Ion,",
        "User:Dear Ion,",
        "[10:42] Hi Ion,",
        "12/03/2026, 10:42 - Ana Ruiz: Hi Ion,",
        "## User: Hi Ion,",
        "Hi Ion: thanks",
        "User: Hi Ion and Ana, see below",
        "User: Ok. Hi Ion,",
        "https://example.com: Hi Ion,",
    ],
)
def test_not_a_label_prefix_registers_nothing(fmt: str, text: str) -> None:
    _check(text, fmt, text.replace("ana@example.com", "{{EMAIL_1}}"), [])


@pytest.mark.parametrize(
    ("line", "end"),
    [
        ("User: Hi", 6),
        ("User:", 5),
        ("  User: Hi", 8),
        ("**Assistant:** Hi", 14),
        ("[10:42] Ana: Hi", 13),
        ("[10:42 PM] **User:** Hi", 20),
        ("Speaker 1: Hi", 11),
        ("User 22: Hi", 9),
        ("Error 42: Hi", 10),
        ("Marta Núñez: Hi", 13),
        ("Ana María Ruiz: Hi", 16),
        ("O'Brien-Smith: Hi", 15),
        ("Dr. Ruiz: Hi", 10),
        ("User\t2: Hi", 8),
        ("One Two Three Four: Hi", None),
        ("Speaker 1234: Hi", None),
        ("1 User: Hi", None),
        ("42: Hi", None),
        ("User 1 2: Hi", None),
        ("key=value: Hi", None),
        ("src/app.py: Hi", None),
        ("ana@example.com: Hi", None),
        ("> User: Hi", None),
        ("- name: Hi", None),
        ("https://example.com", None),
        ("C:\\Users\\x", None),
        ("User:Hi", None),
        ("## User: Hi", None),
        ("[10:42] Hi Ion,", None),
        ("12/03/2026, 10:42 - Ana Ruiz: Hi", None),
        ("_user: Hi", None),
        ("User_1: Hi", None),
        ("", None),
    ],
)
def test_label_end(line: str, end: int | None) -> None:
    assert capture._label_end(line) == end


_PARITY_PROBES = (
    [text for text, _e, _v in _GREETING_PROBES]
    + [text for text, _e, _v in _SIG_PROBES if not text.startswith("sig@")]
    + [
        f"{g} {n},\n{n} {v}."
        for g, n, v in [
            ("Cześć Pani", "Kowalska", "dzwoniła"),
            ("Dzień dobry Panie", "Nowak", "dzwonił"),
            ("Dzień dobry, Panie", "Nowak", "dzwonił"),
            ("Szanowna Pani", "Kowalska", "dzwoniła"),
            ("Ahoj Paní", "Nováková", "volala"),
            ("Dobrý den, pane", "Novák", "volal"),
            ("Cześć PANI", "Kowalska", "dzwoniła"),
        ]
    ]
    + [f"Cześć Pani Kowalska{end}" for end in ["!", ".", "", " ,", "\nKowalska dzwoniła."]]
    + [
        "Dziękuję Pani!",
        "Cześć Pani Doktor,",
        "Szanowny Panie Dyrektorze,",
        "Cześć Pani kowalska,",
        "Cześć Pani Kowalska i Jan",
        "Witam Pana Nowak,",
        "Szanowna Pani Senator,\nsenator i Senator Nowak przyszli.",
        "Cześć Pani Warszawa.",
        "Cześć Pani Anna Kowalska,",
        "Cześć Pani Basiu,\nBasia dzwoniła.",
        "Dobrý den, pane Nováku,\nNovák volal.",
        "Hi Pani Kowalska,",
        "Dear Mrs Rose,\nRose called.",
        "Hi, I'm Ana Ruiz. I'm late, sorry.",
        "Hi, Marta, how are you?",
        "Bonjour Marta !",
        "Salut Marta",
        "Hi Claude,",
        "Hi Marta and Bob, see below",
        "Thanks Again!",
        "Ok. Hi Marta,",
        "Hi Team Lead,",
        "Thanks Mark Down",
        "Hi Field,",
        "Hi Fischer,\nFischer said",
    ]
)


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize("text", _PARITY_PROBES)
def test_greeting_after_user_label_matches_line_start(fmt: str, text: str) -> None:
    plain = _red(text, fmt)
    labelled = _red("User: " + text, fmt)
    assert "\n".join(_contents(labelled.text, fmt)) == "User: " + "\n".join(
        _contents(plain.text, fmt)
    )
    assert labelled.token_map["tokens"] == plain.token_map["tokens"]
    assert labelled.report["audit"] == plain.report["audit"]


def _capture_time(text: str) -> float:
    segs = [Segment(0, text, "conversation", (), False, False)]
    best = float("inf")
    for _ in range(3):
        start = time.thread_time()
        capture.capture(segs)
        best = min(best, time.thread_time() - start)
    return best


def test_labelled_transcript_reads_in_linear_time() -> None:
    lines = [
        "Hi Ion, the build on step {i} passed.",
        "Thanks, I will check the log for step {i}.",
        "Dear Ana Ruiz, see the note at line {i}.",
        "Sure, the report for item {i} is ready.",
    ]
    plain = [lines[i % 4].format(i=i) for i in range(20_000)]
    labels = ["User: ", "Assistant: ", "**User:** ", "[10:42] Speaker 1: "]
    labelled = [labels[i % 4] + line for i, line in enumerate(plain)]
    assert _capture_time("\n".join(labelled)) < 2 * _capture_time("\n".join(plain))
