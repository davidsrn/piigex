from __future__ import annotations

import pytest

from piigex.transcript import lexicon as lx

# All names below are fictional.


def test_lexicon_size_and_languages() -> None:
    assert len(lx.COMMON_WORDS) >= 3000
    for words in (
        lx.EN_WORDS,
        lx.ES_WORDS,
        lx.FR_WORDS,
        lx.DE_WORDS,
        lx.IT_WORDS,
        lx.PT_WORDS,
        lx.NL_WORDS,
        lx.TECH_WORDS,
    ):
        assert len(words) >= 250
        assert all(w == w.lower() for w in words)


def test_ambiguous_names_are_common_words() -> None:
    for name in ("will", "mark", "grace", "rosa", "paz", "august"):
        assert lx.is_common(name)
    assert lx.AMBIGUOUS_NAMES <= lx.COMMON_WORDS


@pytest.mark.parametrize("word", ["Using", "WINDOWS", "python", "docker", "très", "Tres", "müde"])
def test_is_common_folds_case_and_accents(word: str) -> None:
    assert lx.is_common(word)


@pytest.mark.parametrize("name", ["Ana", "Marta", "Núñez", "Ruiz", "Gil", "Jo", "Bob", "Lane"])
def test_fictional_test_names_are_not_common(name: str) -> None:
    assert not lx.is_common(name)


@pytest.mark.parametrize(
    "word",
    [
        "Claude",
        "Assistant",
        "Everyone",
        "Allemaal",
        "Monday",
        "Miércoles",
        "Donnerstag",
        "Venerdì",
        "Quinta-feira",
        "Zondag",
        "Diciembre",
        "Août",
        "März",
        "Giugno",
        "Março",
        "Mei",
        "Spanish",
        "Española",
        "Française",
        "Deutsch",
        "Portoghese",
        "Brasileira",
        "Nederlands",
        "Pros",
        "TODO",
        "Cc",
    ],
)
def test_stoplist(word: str) -> None:
    assert lx.is_stop(word)


def test_label_stoplist_is_part_of_stoplist() -> None:
    assert lx.LABEL_STOPLIST <= lx.STOPLIST
    assert lx.is_label_stop("Server")
    assert not lx.is_label_stop("Marta")


def test_mailbox_stoplist() -> None:
    assert lx.is_mailbox_stop("Info")
    assert lx.is_mailbox_stop("noreply")
    assert not lx.is_mailbox_stop("ruiz")


def test_org_words_fold_case_and_accents_except_short_suffixes() -> None:
    assert lx.is_org_word("Team")
    assert lx.is_org_word("CENTRE")
    assert lx.is_org_word("GmbH")
    assert lx.is_org_word("AS")
    assert not lx.is_org_word("Ås")
    assert not lx.is_org_word("Ruiz")


def test_placeholder_names_and_pairs() -> None:
    assert lx.is_placeholder("Foo")
    assert lx.is_placeholder("Mustermann")
    assert not lx.is_placeholder("Fred")
    assert not lx.is_placeholder("Doe")
    assert lx.is_placeholder_pair("John  Doe")
    assert lx.is_placeholder_pair("jane roe")
    assert not lx.is_placeholder_pair("Ana Doe")


@pytest.mark.parametrize("value", ["Public", "Default User", "ALL USERS", "ec2-user", "www-data"])
def test_excluded_accounts(value: str) -> None:
    assert lx.is_excluded_account(value)


def test_excluded_hosts() -> None:
    assert lx.is_excluded_host("localhost")
    assert lx.is_excluded_host("codespaces-4f2a1b")
    assert not lx.is_excluded_host("workbox")


def test_fold_and_key() -> None:
    assert lx.fold("Núñez") == "Nunez"
    assert lx.key("NÚÑEZ") == "nunez"
