from __future__ import annotations

import gc
import subprocess
import time

import pytest
from _timing import cpu_per_call

from piigex.transcript import capture
from piigex.transcript.capture import SelfIdentity, iter_contexts, read_tokens
from piigex.transcript.redactor import TranscriptRedactor
from piigex.transcript.registry import Registry
from piigex.transcript.segments import Segment, Zone

# All names, accounts and hosts below are fictional.


def seg(
    text: str,
    zone: Zone = "conversation",
    key_path: tuple[str | int, ...] = (),
    index: int = 0,
    *,
    opaque: bool = False,
    structural: bool = False,
) -> Segment:
    return Segment(index, text, zone, key_path, opaque, structural)


def names(
    text: str, zone: Zone = "conversation", key_path: tuple[str | int, ...] = ()
) -> list[str]:
    return [c.name for c in capture.capture([seg(text, zone, key_path)]).names]


def red(text: str) -> str:
    return TranscriptRedactor().redact_text(text, format="text").text


def accounts(text: str) -> list[str]:
    return [a.value for a in capture.capture([seg(text, "machine")]).accounts]


def hosts(text: str) -> list[str]:
    return [h.value for h in capture.capture([seg(text, "machine")]).hosts]


# --- self-introduction --------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "Hello, my name is Marta Núñez and I need help.",
        "call me Marta.",
        "Hola, me llamo Marta Núñez.",
        "mi nombre es Marta",
        "Bonjour, je m'appelle Marta.",
        "je m’appelle Marta",
        "mon nom est Marta Núñez",
        "mon prénom est Marta",
        "Hallo, ich heiße Marta.",
        "ich heisse Marta",
        "mein Name ist Marta Núñez",
        "Ciao, mi chiamo Marta.",
        "il mio nome è Marta",
        "Olá, meu nome é Marta.",
        "me chamo Marta",
        "chamo-me Marta",
        "Hoi, mijn naam is Marta.",
        "ik heet Marta",
    ],
)
def test_strong_intro_positive(text: str) -> None:
    assert names(text)[0] in ("Marta", "Marta Núñez")


@pytest.mark.parametrize(
    "text",
    [
        "my name is Claude",
        "me llamo Claude",
        "je m'appelle Claude",
        "ich heiße Claude",
        "mi chiamo Claude",
        "meu nome é Claude",
        "mijn naam is Claude",
        "you can call me later",
        "my name is Monday",
    ],
)
def test_strong_intro_negative(text: str) -> None:
    assert names(text) == []


def test_strong_intro_trims_following_sentence_word() -> None:
    assert names("my name is Ana Ruiz This is my question") == ["Ana Ruiz"]
    assert names("my name is Ana Ruiz and this is my question") == ["Ana Ruiz"]
    assert names("my name is Will Gil") == ["Will Gil"]


def test_strong_intro_takes_first_six_words() -> None:
    assert names("my name is Ana Bea Cora Dina Elsa Fe Gala") == ["Ana Bea Cora Dina Elsa Fe"]


@pytest.mark.parametrize(
    "text",
    [
        "I'm Ana Ruiz, nice to meet you",
        "I am Ana Ruiz",
        "soy Ana Ruiz",
        "je suis Ana Ruiz",
        "ich bin Ana Ruiz",
        "sono Ana Ruiz",
        "sou Ana Ruiz",
        "ik ben Ana Ruiz",
    ],
)
def test_weak_intro_positive(text: str) -> None:
    assert names(text) == ["Ana Ruiz"]


@pytest.mark.parametrize(
    "text",
    [
        "I'm Spanish.",
        "I'm Using Windows",
        "soy Programador.",
        "I'm Ana.",
        "soy Muy Bueno",
        "je suis Très Content",
        "ich bin Sehr Müde",
        "sono Molto Stanco",
        "sou Muito Feliz",
        "ik ben Heel Blij",
        "I'm ANA RUIZ",
    ],
)
def test_weak_intro_negative(text: str) -> None:
    assert names(text) == []


# --- salutations, signatures, honorifics --------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "Hi Marta,",
        "Hello Marta!",
        "Hey Marta.",
        "Dear Marta Núñez,",
        "Thanks Marta!",
        "Thank you Marta.",
        "Hi, Marta, how are you?",
        "Hola Marta,",
        "Estimada Marta,",
        "Gracias Marta!",
        "Bonjour Marta !",
        "Salut Marta",
        "Chère Marta,",
        "Merci Marta.",
        "Hallo Marta,",
        "Liebe Marta,",
        "Danke Marta!",
        "Ciao Marta!",
        "Cara Marta,",
        "Gentile Marta,",
        "Grazie Marta.",
        "Olá Marta!",
        "Oi Marta,",
        "Obrigado Marta.",
        "Beste Marta,",
        "Hoi Marta!",
        "Bedankt Marta.",
    ],
)
def test_salutation_positive(text: str) -> None:
    assert names(text)[0] in ("Marta", "Marta Núñez")


@pytest.mark.parametrize(
    "text",
    [
        "Hi There,",
        "Hello World!",
        "Hola Equipo,",
        "Bonjour Tous,",
        "Hallo Alle,",
        "Ciao Tutti!",
        "Olá Pessoal!",
        "Hoi Allemaal!",
        "Hi Claude,",
        "Hi Marta and Bob, see below",
        "Thanks Again!",
        "Ok. Hi Marta,",
    ],
)
def test_salutation_negative(text: str) -> None:
    assert names(text) == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Best regards,\nMarta Núñez", "Marta Núñez"),
        ("Cheers\n\nMarta", "Marta"),
        ("Un saludo,\nMarta", "Marta"),
        ("Cordialement,\nMarta", "Marta"),
        ("Mit freundlichen Grüßen\nMarta Núñez", "Marta Núñez"),
        ("Cordiali saluti,\nMarta", "Marta"),
        ("Atenciosamente,\n\nMarta", "Marta"),
        ("Met vriendelijke groet,\nMarta", "Marta"),
        ("thanks for that\n-- \nMarta Núñez", "Marta Núñez"),
    ],
)
def test_signature_positive(text: str, expected: str) -> None:
    assert names(text) == [expected]


@pytest.mark.parametrize(
    "text",
    [
        "Regards,\nThe Team",
        "Thanks,\nSupport Team",
        "Saludos,\nEquipo",
        "Regards,\nMarta wrote this",
        "Regards,",
    ],
)
def test_signature_negative(text: str) -> None:
    assert names(text) == []


@pytest.mark.parametrize(
    "prefix",
    [
        "Dr",
        "Dr.",
        "Mr.",
        "Mrs",
        "Ms",
        "Miss",
        "Prof.",
        "Sr.",
        "Sra.",
        "Srta.",
        "Doña",
        "Mme",
        "Mlle",
        "Herr",
        "Frau",
        "Sig.",
        "Sig.ra",
        "Dott.",
        "Dott.ssa",
        "Dhr.",
        "Mevr.",
    ],
)
def test_honorific_positive(prefix: str) -> None:
    assert names(f"I spoke with {prefix} Ruiz yesterday") == ["Ruiz"]


@pytest.mark.parametrize(
    "text", ["Dr Strange is a film", "Mr Monday", "Frau Morgen", "ask Dr Ana Bea Cora Dina"]
)
def test_honorific_negative(text: str) -> None:
    assert names(text) == []


def test_honorific_possessive_is_stripped() -> None:
    assert names("Dr Ruiz's office") == ["Ruiz"]


# --- zones -------------------------------------------------------------------------------


def test_conversational_cue_in_machine_zone_registers_nothing() -> None:
    assert names("my name is Marta Núñez", zone="machine") == []
    assert names("Hi Marta,\nI'm Ana Ruiz", zone="machine") == []


def test_git_author_in_machine_zone_registers() -> None:
    text = "commit 1a2b3c\nAuthor: Ana Ruiz <ana@example.com>\nDate: today"
    assert names(text, zone="machine") == ["Ana Ruiz"]


def test_opaque_and_structural_segments_are_skipped() -> None:
    segs = [
        seg("my name is Marta Núñez", opaque=True),
        seg("my name is Ana Ruiz", structural=True, index=1),
    ]
    assert capture.capture(segs).names == []


# --- identity rules -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "Author: Ana Ruiz <ana@example.com>",
        "    Co-Authored-By: Ana Ruiz <ana@example.com>",
        "Signed-off-by: Ana Ruiz <ana@example.com>",
        "Committer: Ana Ruiz <ana@example.com>",
        'git config --global user.name "Ana Ruiz"',
        "git config user.name 'Ana Ruiz'",
        "git config user.name Ana Ruiz",
        "[core]\n\tname = Nope Here\n[user]\n\tname = Ana Ruiz\n\temail = a@example.com",
    ],
)
def test_git_identity_positive(text: str) -> None:
    assert names(text, zone="machine") == ["Ana Ruiz"]


@pytest.mark.parametrize(
    "text",
    [
        "Co-Authored-By: Claude <noreply@anthropic.com>",
        "Co-Authored-By: Claude Opus 4.5 <noreply@anthropic.com>",
        "Author: dependabot[bot] <support@github.com>",
        "[core]\n\tname = Ana Ruiz",
    ],
)
def test_git_identity_negative(text: str) -> None:
    assert names(text, zone="machine") == []


@pytest.mark.parametrize(
    "key_path",
    [
        ("full_name",),
        ("profile", "display_name"),
        ("author_name",),
        ("user_name",),
        ("sender_name",),
        ("given_name",),
        ("family_name",),
        ("message", "author", "name"),
        ("owner", "name"),
        ("items", 0, "creator", "name"),
        ("account", "name"),
        ("sender", "name"),
        ("user", "name"),
    ],
)
def test_json_name_fields_positive(key_path: tuple[str | int, ...]) -> None:
    assert names("Ana Ruiz", zone="machine", key_path=key_path) == ["Ana Ruiz"]


@pytest.mark.parametrize(
    ("value", "key_path"),
    [
        ("Ana Ruiz", ("tool", "name")),
        ("Ana Ruiz", ("name",)),
        ("anaruiz", ("user_name",)),
        ("Claude", ("author", "name")),
        ("Ana Ruiz", ("items", 0)),
    ],
)
def test_json_name_fields_negative(value: str, key_path: tuple[str | int, ...]) -> None:
    assert names(value, zone="machine", key_path=key_path) == []


def test_mailbox_pairs_are_collected_but_not_names() -> None:
    caps = capture.capture([seg("write to ana.ruiz@example.com or bob_lane@example.com")])
    assert [(m.first, m.last) for m in caps.mailboxes] == [("ana", "ruiz"), ("bob", "lane")]
    assert caps.names == []


def test_capitalized_index_ignores_addresses() -> None:
    caps = capture.capture([seg("Ana.Ruiz@example.com said Hello to Bob")])
    assert "ana" not in caps.capitalized
    assert {"hello", "bob"} <= caps.capitalized


# --- speaker labels ----------------------------------------------------------------------


def test_speaker_labels_plain_forms() -> None:
    text = "Marta: hi\nBob: hey\n[10:31] Marta: ok\n**Bob:** sure\n### Marta\nhello"
    assert sorted(names(text)) == ["Bob", "Marta"]


def test_speaker_label_needs_two_lines_and_two_labels() -> None:
    assert names("Marta: hi\nMarta: again") == []
    assert names("Marta: hi\nBob: hey\nBob: ok") == ["Bob"]


def test_speaker_labels_with_roles_count_as_distinct() -> None:
    assert names("User: hi\nMarta: hey\nUser: ok\nMarta: fine") == ["Marta"]


_LOCAL_ROLE_LABELS = [
    ("Użytkownik", "Asystent"),
    ("Uzytkownik", "Asystentka"),
    ("Uživatel", "Asistent"),
    ("Uzivatel", "Asistentka"),
    ("Användare", "Assistent"),
    ("Anvandare", "Assistenten"),
    ("Bruger", "Assistent"),
    ("Bruker", "Assistent"),
    ("Käyttäjä", "Avustaja"),
    ("Kayttaja", "Avustaja"),
    ("Utilizator", "Asistent"),
    ("Utilizatorul", "Asistentul"),
    ("Kullanıcı", "Asistan"),
    ("Kullanici", "Asistan"),
    ("Usuario", "Asistente"),
    ("Benutzer", "Assistent"),
    ("Utente", "Assistente"),
    ("Gebruiker", "Assistent"),
]


@pytest.mark.parametrize(("user", "assistant"), _LOCAL_ROLE_LABELS)
def test_localized_role_labels_register_no_person(user: str, assistant: str) -> None:
    text = f"{user}: hi\n{assistant}: hello\n{user}: ok\n{assistant}: fine\n**{user}:** more"
    assert names(text) == []
    assert red(text) == text


@pytest.mark.parametrize(("user", "assistant"), _LOCAL_ROLE_LABELS)
def test_localized_role_labels_count_as_distinct(user: str, assistant: str) -> None:
    text = f"{user}: hi\nAnna Kowalska: hey\n{assistant}: ok\nAnna Kowalska: fine\n{user}: bye"
    assert names(text) == ["Anna Kowalska"]
    out = red(text)
    assert "Anna" not in out and "Kowalska" not in out
    assert out.startswith(f"{user}: hi\n{{{{PERSON_1}}}}: hey\n{assistant}: ok")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "Mr Ali Demir came. Ali left, ali. Demir stayed.",
            "Mr {{PERSON_1}} came. Ali left, ali. {{PERSON_1}} stayed.",
        ),
        ("Hi Ali Demir,\nali demir is here", "Hi {{PERSON_1}},\n{{PERSON_1}} is here"),
        ("Sayın Ali Demir geldi. Demir gitti.", "Sayın {{PERSON_1}} geldi. {{PERSON_1}} gitti."),
        ("Dear Ali Demir,", "Dear {{PERSON_1}},"),
        ("Herr Ali Demir kam.", "Herr {{PERSON_1}} kam."),
        ("Regards,\nAli Demir", "Regards,\n{{PERSON_1}}"),
        ("Hei Dag Hansen,\nDag kom. Hansen kom.", "Hei {{PERSON_1}},\nDag kom. {{PERSON_1}} kom."),
        ("Hi Can Demir,\nDemir came.", "Hi {{PERSON_1}},\n{{PERSON_1}} came."),
        ("Mr Mark Demir came. Demir left.", "Mr {{PERSON_1}} came. {{PERSON_1}} left."),
        ("Sayın Ali Demir", "Sayın {{PERSON_1}}"),
        ("Hej Ville Tuomi,\nTuomi kom.", "Hej {{PERSON_1}},\n{{PERSON_1}} kom."),
        ("Hei Ole Hansen,\nHansen kom.", "Hei {{PERSON_1}},\n{{PERSON_1}} kom."),
    ],
)
def test_common_word_given_name_with_a_second_name_word(text: str, expected: str) -> None:
    assert red(text) == expected


def test_common_word_given_name_gets_no_alias_of_its_own() -> None:
    reg = Registry.build([seg("Mr Ali Demir came.")])
    assert [p.name for p in reg.persons] == ["Ali Demir"]
    assert reg.persons[0].aliases == ("Demir",)


@pytest.mark.parametrize(
    "text",
    [
        "Hi All Team,",
        "Dear Sir Madam,",
        "Mr Big Shot came.",
        "Mr Nice Guy came.",
        "Hello New York!",
        "Hi Good Morning!",
        "Hey Hello World!",
        "Thanks So Much!",
        "Hi Quick Question,",
        "Hola Buenos Días!",
        "Hola Queridas Todas!",
        "Bonjour Mes Amis!",
        "Merci Beaucoup Encore!",
        "Danke Schön Nochmal!",
        "Hallo Zusammen Leute!",
        "Grazie Mille Ancora!",
        "Olá Bom Dia!",
        "Obrigado Pela Ajuda!",
        "Hoi Lieve Mensen!",
        "Bedankt Voor Alles!",
        "Cześć Drodzy Przyjaciele!",
        "Hej Kära Vänner!",
        "Bună Dragi Prieteni!",
        "Merhaba Sevgili Arkadaşlar!",
        "Regards,\nBest Wishes",
        # The first word must be a given name that is also a common word.
        "Hello Docker Desktop!",
        "Hi Power Automate,",
        "Hi Rust Analyzer,",
        "Hello Rust Community!",
        "Hi Python Developers,",
        "Dear Search Committee,",
        "Best,\nData Science",
        "Hello Support Desk!",
        "Hi Mac Mini,",
        "Hello Las Vegas!",
        "Hi Long Beach!",
        "Hola Gran Canaria!",
        "Hola Mucho Gusto!",
        "Hej Stora Gruppen!",
        "Hallo Ihr Lieben!",
        "Sayın Yetkili Kişi,",
        "Sayın Proje Yöneticisi,",
        "Pan Dyrektor Generalny przyszedł.",
        # Pack words that are never rejected but are no given names.
        "Hi Into Darkness,",
        "Hola Lo Siento!",
        "Hello Lo Fi!",
        "Hi Dom Perignon,",
        # A title written after the name is no surname.
        "Merhaba Ali Bey!",
        "Sayın Ali Bey,",
        "Sayın Can Bey,",
        "Merhaba Ali Hanım!",
        "Sayın Can Efendi,",
        "Merhaba Ali Beyler!",
        "Merhaba Ali Beyin!",
        "Sayın Can Hanımlar,",
    ],
)
def test_common_head_false_positives(text: str) -> None:
    assert names(text) == []


@pytest.mark.parametrize(
    "text",
    [
        "Hallo Ihr Lieben!\nWir lieben das Projekt.",
        "Hello Docker Desktop!\nOpen C:\\Users\\Public\\Desktop and the desktop app.",
        "Hi Rust Analyzer,\nthe analyzer is slow.",
        "Sayın Proje Yöneticisi,\nproje yöneticisi geldi.",
        "Merhaba Ali Bey!\nMehmet Bey geldi.",
        "Sayın Ali Bey,\nBey geldi.",
    ],
)
def test_common_head_false_positives_leave_prose_alone(text: str) -> None:
    assert red(text) == text


def test_label_surname_does_not_end_an_intro() -> None:
    assert names("my name is Anna Bruker") == ["Anna Bruker"]
    assert names("Jeg heter Ingrid Bruker.") == ["Ingrid Bruker"]


@pytest.mark.parametrize(
    "text",
    [
        "**Pros:** a\n**Cons:** b\n**Pros:** c\n**Cons:** d",
        "Server: a\nClient: b\nServer: c\nClient: d",
        "Error: x\nError: y\nWarning: z\nWarning: w",
        "ValueError: x\nTypeError: y\nValueError: z\nTypeError: w",
        "Python: 3.12\nDocker: 24\nPython: 3.11\nDocker: 25",
        "### Overview\ntext\n### Usage\nmore\n### Overview\n### Usage",
        "NOTE: a\nTODO: b\nNOTE: c\nTODO: d",
    ],
)
def test_speaker_labels_negative(text: str) -> None:
    assert names(text) == []


def test_speaker_labels_only_in_plain_text() -> None:
    text = "Marta: hi\nBob: hey\nMarta: ok\nBob: sure"
    assert names(text, key_path=("content",)) == []
    assert names(text, zone="machine") == []


# --- accounts and hosts ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (r"C:\Users\mnunez\repo", "mnunez"),
        ("C:/Users/mnunez/repo", "mnunez"),
        (r"C:\\Users\\mnunez\\repo", "mnunez"),
        ("file:///c%3A/Users/mnunez/repo", "mnunez"),
        ("path=C%3A%5CUsers%5Cmnunez%5Crepo", "mnunez"),
        ("/home/mnunez/repo", "mnunez"),
        ("/Users/mnunez/repo", "mnunez"),
        ("/var/home/mnunez/repo", "mnunez"),
        ("/mnt/c/Users/mnunez/repo", "mnunez"),
        ("see ~mnunez/notes", "mnunez"),
        (r"PS C:\Users\mnunez> dir", "mnunez"),
        ("12345+mnunez@users.noreply.github.com", "mnunez"),
        ("mnunez@users.noreply.github.com", "mnunez"),
        ("~/.claude/projects/c--Users-mnunez-repo/abc.jsonl", "mnunez"),
        ("projects/-Users-mnunez-dev/x", "mnunez"),
        ("projects/-home-mnunez-dev/x", "mnunez"),
        ("cd /home/jo/", "jo"),
        ("C:\\Users\\mnunez.", "mnunez"),
    ],
)
def test_account_contexts(text: str, expected: str) -> None:
    assert expected in accounts(text)


@pytest.mark.parametrize(
    "text",
    [
        "https://example.com/home/about",
        "some-home-made-thing",
        "git@github.com:org/repo",
        "mail ana@example.com: hello",
        "see ~/notes",
        "C:\\Users\\",
    ],
)
def test_account_contexts_negative(text: str) -> None:
    assert accounts(text) == []


@pytest.mark.parametrize(
    ("line", "user", "host"),
    [
        ("mnunez@workbox:~/repo$ ls", "mnunez", "workbox"),
        ("(venv) mnunez@workbox:/srv/app# ls", "mnunez", "workbox"),
        ("[mnunez@workbox repo]$ ls", "mnunez", "workbox"),
        ("ana@Anas-MacBook-Pro ~ % ls", "ana", "Anas-MacBook-Pro"),
        ("ana@Anas-MacBook-Pro ~ % git status", "ana", "Anas-MacBook-Pro"),
        ("ana@Anas-MacBook-Pro project % git status", "ana", "Anas-MacBook-Pro"),
        ("ana@Anas-MacBook-Pro my-app.v2 % ls", "ana", "Anas-MacBook-Pro"),
        ("ana@build01 project $ ls", "ana", "build01"),
        ("[ana@build01 project]$ ls", "ana", "build01"),
        ("mnunez@DESKTOP-AB12CD3 MINGW64 ~/repo", "mnunez", "DESKTOP-AB12CD3"),
    ],
)
def test_shell_prompts(line: str, user: str, host: str) -> None:
    hits = list(iter_contexts("output\n" + line))
    assert ("user", user) in [(h.kind, h.value) for h in hits]
    assert ("host", host) in [(h.kind, h.value) for h in hits]


def test_zsh_prompt_outside_home_is_redacted() -> None:
    out = red("ana@Anas-MacBook-Pro project % git status\nOn branch main")
    assert "Anas-MacBook-Pro" not in out
    assert "ana@" not in out
    assert "project % git status" in out


@pytest.mark.parametrize(
    "text",
    [
        "ana@example.com project % done",
        "ana@example.com is 50% done",
        "ana@example.com and then some words",
        "write to ana@example.com project files today",
        "ana@workbox two words % done",
        "ana@workbox project and more",
    ],
)
def test_email_followed_by_words_is_not_a_prompt(text: str) -> None:
    assert list(iter_contexts("output\n" + text)) == []


@pytest.mark.parametrize(
    "text",
    [
        "git@github.com:org/repo",
        "mail ana@example.com: hello",
        "user ana@workbox:~/x$",
        "ana@workbox:~/repo and nothing else",
    ],
)
def test_not_prompts(text: str) -> None:
    assert [h for h in iter_contexts(text) if h.kind == "host"] == []


def test_hosts_windows_and_private_suffix() -> None:
    found = hosts("on DESKTOP-AB12CD3 and build-01.corp and nas.home.arpa and Anas-MBP.local")
    assert found == ["DESKTOP-AB12CD3", "build-01.corp", "nas.home.arpa", "Anas-MBP.local"]


@pytest.mark.parametrize(
    "text", ["settings.local.json", ".env.local", "DESKTOP-AB12", "xDESKTOP-AB12CD3"]
)
def test_hosts_negative(text: str) -> None:
    assert hosts(text) == []


def test_remote_owners() -> None:
    caps = capture.capture(
        [
            seg(
                "git@github.com:mnunez/repo.git https://gitlab.com/ana-ruiz/x "
                "https://docs.python.org/3/library https://example.com/team/repo.git",
                "machine",
            )
        ]
    )
    assert [r.value for r in caps.remotes] == ["mnunez", "ana-ruiz", "team"]


def test_mac_host_person() -> None:
    assert capture.mac_host_person("Anas-MacBook-Pro") == "Ana"
    assert capture.mac_host_person("Bobs-Mac-mini.local") == "Bob"
    assert capture.mac_host_person("workbox") is None


# --- tokens and shape --------------------------------------------------------------------


def test_read_tokens_stops_at_digits_and_long_gaps() -> None:
    assert [t[0] for t in read_tokens("Ana Ruiz2 x", 0)] == ["Ana"]
    assert [t[0] for t in read_tokens("Ana     Ruiz", 0)] == ["Ana"]
    assert [t[0] for t in read_tokens("Ana ", 0)] == ["Ana"]
    assert [t[0] for t in read_tokens("O'Brien Jean-Luc", 0)] == ["O'Brien", "Jean-Luc"]


def test_particles_between_name_words() -> None:
    assert names("my name is Juan de la Cruz") == ["Juan de la Cruz"]
    assert names("my name is Ana de") == ["Ana"]


def test_camel_case_prefixes_allowed() -> None:
    assert capture.is_name_word("McDonald", strict=True)
    assert not capture.is_name_word("ValueError", strict=True)
    assert capture.is_name_word("ValueError", strict=False)


# --- self identity -----------------------------------------------------------------------


def _fake_run(stdout: str = "", returncode: int = 0, exc: BaseException | None = None):  # type: ignore[no-untyped-def]
    calls: list[list[str]] = []

    def run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        assert kwargs["timeout"] == 5
        if exc is not None:
            raise exc
        return subprocess.CompletedProcess(args, returncode, stdout=stdout, stderr="")

    return run, calls


def test_read_self_identity_reads_only_name_account_host(monkeypatch: pytest.MonkeyPatch) -> None:
    run, calls = _fake_run("Marta Núñez\n")
    monkeypatch.setattr(capture.subprocess, "run", run)
    monkeypatch.setattr(capture.getpass, "getuser", lambda: "mnunez")
    monkeypatch.setattr(capture.socket, "gethostname", lambda: "DESKTOP-AB12CD3")
    ident = capture.read_self_identity()
    assert ident == SelfIdentity("Marta Núñez", "mnunez", "DESKTOP-AB12CD3", ())
    assert calls == [["git", "config", "user.name"]]


@pytest.mark.parametrize("exc", [FileNotFoundError("git"), subprocess.TimeoutExpired(["git"], 5)])
def test_read_self_identity_git_missing(
    monkeypatch: pytest.MonkeyPatch, exc: BaseException
) -> None:
    run, _ = _fake_run(exc=exc)
    monkeypatch.setattr(capture.subprocess, "run", run)
    monkeypatch.setattr(capture.getpass, "getuser", lambda: "mnunez")
    monkeypatch.setattr(capture.socket, "gethostname", lambda: "workbox")
    ident = capture.read_self_identity()
    assert ident.git_name is None
    assert ident.account == "mnunez"
    assert any("git is not available" in n for n in ident.notes)


def test_read_self_identity_failures_are_notes(monkeypatch: pytest.MonkeyPatch) -> None:
    run, _ = _fake_run(returncode=1)

    def no_user() -> str:
        raise OSError("no user")

    def no_host() -> str:
        raise OSError("no host")

    monkeypatch.setattr(capture.subprocess, "run", run)
    monkeypatch.setattr(capture.getpass, "getuser", no_user)
    monkeypatch.setattr(capture.socket, "gethostname", no_host)
    ident = capture.read_self_identity()
    assert (ident.git_name, ident.account, ident.host) == (None, None, None)
    assert len(ident.notes) == 3


# --- ReDoS -------------------------------------------------------------------------------

_ADVERSARIAL = [
    "a" * 50_000,
    "A" * 50_000,
    "Aa " * 16_667,
    "my name is " * 4_545,
    "Hi " * 16_667,
    ("Marta-" * 8_333),
    "\\" * 50_000,
    "C:\\Users\\" * 5_000,
    "/home/" * 8_333,
    "-Users-" * 7_142,
    "a@b" * 16_667,
    "a.b@" * 12_500,
    "a." * 25_000 + "local",
    "(" * 50_000,
    "[a@b " * 10_000,
    "ana@workbox:~" + "/" * 50_000,
    "Author: " + "A" * 50_000,
    "**" + "a" * 50_000,
    "# " + "a " * 25_000,
    "[1" + ":" * 50_000,
    "git@" + "a" * 50_000,
    "https://" + "a." * 25_000,
    "Ana " * 12_500,
    "%5CUsers%5C" * 4_545,
    "1+" * 25_000,
    "C:\\Users\\" + "a " * 25_000,
    "a\\" * 25_000,
    "/System/Volumes/Data/Users/" * 1_851,
    "{{A_1}}@" * 6_250,
    "C--Users-" + "a-" * 25_000,
    "PS C:\\Users\\" + "Qz " * 16_667,
    'cd "C:\\Users\\' + "Qz Leeman " * 5_000,
    "C:\\Users\\Qz Leeman" * 2_500,
    "my name is Ana " + "de la " * 8_333,
    "Soy Ana " + "De " * 16_667,
    "C:\\Users\\" + "a  " * 16_667,
    "C:\\Users\\" + "Qz Lee Mo Ra Ti Vo\n" * 2_500,
    "C:\\Users\\Qz" + " is" * 16_667,
    "my name is Ana " + "De La " * 8_333,
    "Soy Ana " + "de la Cruz " * 4_545,
    "my name is Ali " + "Can " * 12_500,
    "my name is Ana " + "Status " * 7_142,
    "\x1b[" * 25_000,
    "\x1b[?" + "1" * 50_000,
    "\x1b]" + "a" * 50_000,
    "\\u001b[" * 8_333 + "a@b:~$",
    ("\x1b[?2004h" * 4 + "a") * 5_000,
    "my name is Jo " + "Can " * 12_500,
    "Hi " + "I'm " * 12_500,
    "C:\\Users\\Qz" + "\u00a0Lee" * 12_500,
    "C:\\Users\\Qz Leeman" + ":" * 50_000,
    "a@b" + "\x1b[0m" * 12_500,
    "\x1b]0;a@b: ~/" + "x" * 50_000,
    "\x1b]0;" * 12_500,
    "my name is Ana " + "Monday " * 7_142,
    "I'm Ana Ruiz " + "Can Bob " * 6_250,
    "C:\\Users\\mnunez" + "   1" * 12_500,
    "ssh " * 12_500,
    "ssh" + " -p 22" * 8_333,
    "ssh -o " + "a" * 50_000,
    "scp" + " a" * 25_000 + "@b",
    "scp " + "a " * 25_000 + "b@c:",
    "ssh a@" + "b." * 25_000,
    "ssh " + "a@b " * 12_500,
    " " * 50_000 + "a@b:~$",
    "\\033]0;" + "a" * 50_000,
    "\\033]0;a@b" + " x" * 25_000,
    "\x1b]" + "\\a" * 25_000,
    "\\033]0;t\\007" * 7_142 + "a@b:~$",
    "C:\\Users\\Qz Leeman" + " Lee" * 12_500,
    "C:\\Users\\Qz Leeman" + "   <DIR>" * 6_250,
    "C:\\Users\\Qz Leeman Desktop" * 1_851,
    "Hi Jo " + "Park " * 10_000,
    "Regards,\n" + "Jo Park\n" * 6_250,
    "my name is Julio " + "Ruiz " * 10_000,
    "I'm Ana " + "Abril " * 10_000,
    "scp" + " a/b" * 16_666,
    "scp" + " -p 2" * 10_000 + " a@b:",
    "$ scp " + "a." * 25_000,
    "rsync " + "x: " * 16_666,
    "scp" + " a/" * 16_666 + "@b",
    "x" * 50_000 + "$ scp a@b:",
    "[" + "a" * 50_000,
    "PS " + "a" * 50_000,
    "scp " + "-" * 50_000,
    "scp " + "~" * 50_000 + " a@b:",
    "C:\\Users\\Bob" + " Then" * 12_500,
    "C:\\Users\\Ana" + " Links" * 12_500,
    "`scp " * 10_000,
    "&& scp " * 7_142,
    "1. scp " * 7_142 + "a@b:",
    "sudo " * 10_000 + "scp a@b:",
    "scp" + " a.b" * 12_500 + " c@d:",
    "scp" + " e.g." * 10_000 + " c@d:",
    "scp " + "a." * 25_000 + " c@d:",
    "$" * 50_000 + " scp a@b:",
    "(" * 50_000 + "scp",
    "jag heter Sara " + "Lindqvist " * 10_000,
    "Pan " * 12_500,
    "Hej " * 12_500,
    "Mvh\n" * 12_500,
    "benim adım " * 5_000,
    '"' + '\\"' * 25_000 + "\\n",
    '"' + "\\t" * 25_000,
]


@pytest.mark.parametrize("pattern", capture.PATTERNS, ids=lambda p: p.pattern[:30])
def test_capture_patterns_are_linear(pattern: object) -> None:
    import re

    assert isinstance(pattern, re.Pattern)
    for text in _ADVERSARIAL:
        start = time.thread_time()
        for _ in pattern.finditer(text):
            pass
        assert time.thread_time() - start < 1.0, text[:20]


def test_capture_whole_pass_is_fast_on_adversarial_input() -> None:
    for text in _ADVERSARIAL:
        assert cpu_per_call(capture.capture, [seg(text)]) < 1.0, text[:20]


# --- fix round 1 -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("my name is Jo Park", ["Jo Park"]),
        ("my name is James White", ["James White"]),
        ("my name is Pedro Campo", ["Pedro Campo"]),
        ("my name is Łukasz Wąs", ["Łukasz Wąs"]),
        ("my name is Ana De La Cruz", ["Ana De La Cruz"]),
        ("my name is Not Important", []),
        ("call me Tomorrow", []),
        ("call me Mark", ["Mark"]),
        ("my name is Ben Lane and I", ["Ben Lane"]),
        ("my name is Ana Ruiz Just checking", ["Ana Ruiz"]),
        ("My name is Ana Para.", ["Ana Para"]),
        ("my name is Ana An", ["Ana An"]),
        ("my name is Ana He", ["Ana He"]),
        ("my name is Ana Con", ["Ana Con"]),
        ("Soy Ana De La Cruz.", ["Ana De La Cruz"]),
        ("me llamo Ana de la Cruz", ["Ana de la Cruz"]),
        ("me llamo Ana Ruiz y Gil", ["Ana Ruiz y Gil"]),
        ("my name is Anna Maria Lopez Garcia Ruiz", ["Anna Maria Lopez Garcia Ruiz"]),
        ("my name is The Doctor", []),
        ("my name is Ana And Bob", ["Ana"]),
        ("my name is Ana Is here", ["Ana"]),
        ("I'm Ana De La Cruz Gil Soto Vera", ["Ana De La Cruz Gil Soto"]),
        ("Hi Ana y Bob,", []),
    ],
)
def test_strong_intro_function_word_stop(text: str, expected: list[str]) -> None:
    assert names(text) == expected


def test_domain_context_is_not_registered() -> None:
    hits = list(iter_contexts(r"corp\qzlee"))
    assert [(h.value, h.register) for h in hits] == [("qzlee", False)]
    assert accounts(r"corp\qzlee") == []


def test_encoded_context_carries_tail() -> None:
    (hit,) = list(iter_contexts("C--Users-m-qzlee-repo"))
    assert hit.value == "m"
    assert hit.tail.startswith("m-qzlee-repo")


def test_prompt_with_token_yields_other_half() -> None:
    hits = list(iter_contexts("{{PERSON_1}}@lab:~/x$ ls"))
    assert [(h.kind, h.value) for h in hits] == [("host", "lab")]


def _signature_time(lines: int) -> float:
    text = "Thanks\n" * lines
    start = time.perf_counter()
    capture._signatures(seg(text), [])
    return time.perf_counter() - start


def test_signatures_scale_linearly() -> None:
    small = min(_signature_time(10_000) for _ in range(2))
    large = min(_signature_time(40_000) for _ in range(2))
    assert large < 8 * small + 0.05


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("my name is Ana Ruiz Thanks for the help", ["Ana Ruiz"]),
        ("my name is Ana Ruiz Today I tried", ["Ana Ruiz"]),
        ("my name is Ana Ruiz Can you help", ["Ana Ruiz"]),
        ("my name is Ana Ruiz We use Linux", ["Ana Ruiz"]),
        ("my name is Ana Ruiz Please read", ["Ana Ruiz"]),
        ("my name is Ana Ruiz How do I", ["Ana Ruiz"]),
        ("me llamo Ana Ruiz Gracias", ["Ana Ruiz"]),
        ("me llamo Ana Ruiz Hola a todos", ["Ana Ruiz"]),
        ("me llamo Ana Ruiz Pero no", ["Ana Ruiz"]),
        ("me llamo Ana Ruiz Y", ["Ana Ruiz"]),
        ("je m'appelle Ana Ruiz Merci", ["Ana Ruiz"]),
        ("je m'appelle Ana Ruiz Je voudrais", ["Ana Ruiz"]),
        ("ich heiße Ana Ruiz Danke", ["Ana Ruiz"]),
        ("ich heiße Ana Ruiz Ich habe", ["Ana Ruiz"]),
        ("mi chiamo Ana Rossi Grazie", ["Ana Rossi"]),
        ("mi chiamo Ana Rossi Ciao", ["Ana Rossi"]),
        ("meu nome é Ana Silva Obrigado", ["Ana Silva"]),
        ("meu nome é Ana Silva Olá", ["Ana Silva"]),
        ("meu nome é Ana Silva e Costa", ["Ana Silva e Costa"]),
        ("mijn naam is Ana de Vries Dank", ["Ana de Vries"]),
        ("mijn naam is Ana de Vries Ik heb", ["Ana de Vries"]),
        ("my name is Will Smith", ["Will Smith"]),
        ("my name is Ana Para", ["Ana Para"]),
        ("my name is Ana An He", ["Ana An He"]),
        ("Soy Ana De La Cruz Gracias", ["Ana De La Cruz"]),
    ],
)
def test_strong_intro_sentence_starter_stop(text: str, expected: list[str]) -> None:
    assert names(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "I'm Ana Ruiz Thanks",
        "I'm Ana Ruiz This is it",
        "soy Ana Ruiz Gracias",
        "ich bin Ana Ruiz Danke",
        "ik ben Ana Ruiz Dank",
    ],
)
def test_weak_intro_sentence_starter_stop(text: str) -> None:
    assert names(text) == ["Ana Ruiz"]


def test_weak_intro_starter_cannot_shrink_below_two_words() -> None:
    assert names("I'm Ana Thanks") == []


# --- M3.8 registry hardening -------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    ["Soy Ingeniero De Software.", "Soy Fan De La Serie.", "Je suis Fan De La Musique."],
)
def test_title_cased_particle_phrase_is_not_a_name(text: str) -> None:
    assert names(text) == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Soy Ana De La Cruz.", ["Ana De La Cruz"]),
        ("me llamo Ana de la Rosa.", ["Ana de la Rosa"]),
        ("my name is Ana del Campo", ["Ana del Campo"]),
        ("my name is Ana Ruiz Del Valle", ["Ana Ruiz Del Valle"]),
    ],
)
def test_real_particle_names_are_kept(text: str, expected: list[str]) -> None:
    assert names(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("my name is Ali Can", ["Ali Can"]),
        ("my name is Mia Will", ["Mia Will"]),
        ("my name is Ali Can Thanks", ["Ali Can"]),
        ("my name is Ana Can", ["Ana"]),
        ("my name is Ana Ruiz Can you help", ["Ana Ruiz"]),
    ],
)
def test_starter_in_second_position_after_common_word(text: str, expected: list[str]) -> None:
    assert names(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("my name is Ana Ruiz Status", ["Ana Ruiz"]),
        ("my name is Ana Ruiz Note", ["Ana Ruiz"]),
        ("my name is Ana Ruiz Error", ["Ana Ruiz"]),
        ("my name is Ana Ruiz Monday", ["Ana Ruiz"]),
        ("I'm Ana Ruiz Status", ["Ana Ruiz"]),
        ("my name is Ana Con", ["Ana Con"]),
    ],
)
def test_intro_stops_at_label_stop_word(text: str, expected: list[str]) -> None:
    assert names(text) == expected


def _capture_time(text: str) -> float:
    best = float("inf")
    for _ in range(3):
        gc.collect()
        start = time.perf_counter()
        capture.capture([seg(text)])
        best = min(best, time.perf_counter() - start)
    return best


@pytest.mark.parametrize(
    "unit",
    [
        "my name is Ana De La Cruz. ",
        "Soy Ana de la Cruz Gil. ",
        "C:\\Users\\Qz Leeman \\x ",
        "\x1b[?2004hjo@box:~/r$ ls\n",
        "my name is Jo Can Park. ",
        "I'm Ana Ruiz Thanks Bob. ",
        "my name is Ana Ruiz Monday Gil Matin. ",
        "C:\\Users\\mnunez   1,024 bytes\n",
        "\x1b[01;32mjo@box\x1b[00m:\x1b[01;34m~/r\x1b[00m$ ls\n",
        "\x1b]0;jo@box: ~/r\x07\n",
        "$ ssh -p 22 jo@box\n",
        "scp f jo@box:/tmp\n",
        "  jo@box:~$ ls\n",
        "\\033]0;jo@box\\007\n",
        "C:\\Users\\Qz Leeman Desktop\n",
        "C:\\Users\\Qz Leeman   <DIR>\n",
        "Hi Jo Park,\nRegards,\nJo Park\n",
        "my name is Julio Ruiz Can Bob. ",
        "I'm Ana Abril Gil. ",
        "$ scp -P 22 ./a.txt jo@box:/tmp\n",
        "rsync is slow, ask jo@box later\n",
        "C:\\Users\\Bob Then Alice ran it\n",
        "Thanks Bob Great!\n",
        "cd /tmp && scp f.txt jo@box:/tmp\n",
        "`rsync -av src/ jo@box:/dst` ok\n",
        "scp e.g. jo@box now\n",
        "Regards,\nJo Read\n",
    ],
)
def test_particle_and_profile_capture_scales_linearly(unit: str) -> None:
    def ratio() -> float:
        n = 250
        small = _capture_time(unit * n)
        while small < 0.05:
            n *= 2
            small = _capture_time(unit * n)
        return _capture_time(unit * (4 * n)) / small

    assert any(ratio() < 6 for _ in range(3))


# --- M3.8 review round 1 -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("my name is Ana De La Rosa", ["Ana De La Rosa"]),
        ("me llamo Ana De La Paz", ["Ana De La Paz"]),
        ("my name is Mia De La Paz", ["Mia De La Paz"]),
        ("my name is Ana Del Sol", ["Ana Del Sol"]),
        ("me llamo Ana De Las Mercedes", ["Ana De Las Mercedes"]),
        ("my name is Ana De La Luz", ["Ana De La Luz"]),
        ("mi nombre es Ana Del Campo", ["Ana Del Campo"]),
        ("my name is Ana Van Der Berg", ["Ana Van Der Berg"]),
        ("my name is Jo De Wit", ["Jo De Wit"]),
        ("my name is Ana Le Blanc", ["Ana Le Blanc"]),
        ("Soy Ingeniero De Software.", []),
        ("Soy Fan De La Serie.", []),
        ("Je suis Fan De La Musique.", []),
        ("Soy Chef De Cocina.", []),
    ],
)
def test_title_cased_particle_names(text: str, expected: list[str]) -> None:
    assert names(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Hi, I'm Ana Ruiz.", ["Ana Ruiz"]),
        ("Hello I've got it", []),
        ("Hi I'd say,", []),
        ("Hi It's me,", []),
        ("Hey That's it,", []),
        ("Hi Don't,", []),
        ("Hi I’ll,", []),
        ("my name is Seán O'Brien", ["Seán O'Brien"]),
        ("Hi D'Angelo,", ["D'Angelo"]),
        ("Hi N'Diaye,", ["N'Diaye"]),
    ],
)
def test_contractions_are_not_name_words(text: str, expected: list[str]) -> None:
    assert names(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("me llamo Marta Domingo Núñez", ["Marta Domingo Núñez"]),
        ("my name is Ana Mayo", ["Ana Mayo"]),
        ("me llamo Ana Abril Gil", ["Ana Abril Gil"]),
        ("my name is Jo English", ["Jo English"]),
        ("my name is Bob French", ["Bob French"]),
        ("my name is Ana March", ["Ana March"]),
        ("my name is Ana Gallego", ["Ana Gallego"]),
        ("me llamo Marta Alemán", ["Marta Alemán"]),
        ("my name is Bob Welsh", ["Bob Welsh"]),
        ("my name is Ana Mayo Thanks Bob", ["Ana"]),
        ("my name is Ana Ruiz Spanish", ["Ana Ruiz"]),
        ("Je m'appelle Marta Lundi Matin.", ["Marta"]),
        ("my name is Jo English Gil", ["Jo English Gil"]),
        ("my name is Ana Pro", ["Ana Pro"]),
        ("my name is Ana Ruiz Status", ["Ana Ruiz"]),
        ("my name is Ana Ruiz Notes", ["Ana Ruiz"]),
        ("my name is Monday Ruiz", ["Monday Ruiz"]),
    ],
)
def test_label_words_and_trailing_hard_stops_cut_an_intro(text: str, expected: list[str]) -> None:
    assert names(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("my name is Jo Can Park", ["Jo Can Park"]),
        ("my name is Ana Will Smith", ["Ana Will Smith"]),
        ("my name is Ana And Bob", ["Ana"]),
        ("my name is Ana Ruiz Can you help", ["Ana Ruiz"]),
        ("my name is Ana Ruiz Can You help", ["Ana Ruiz"]),
        ("my name is Ana Ruiz This Is it", ["Ana Ruiz"]),
        ("my name is Ana Ruiz Thanks", ["Ana Ruiz"]),
    ],
)
def test_starter_kept_before_another_name_word(text: str, expected: list[str]) -> None:
    assert names(text) == expected


@pytest.mark.parametrize(
    "prefix",
    [
        "\x1b[?2004h",
        "\\u001b[?2004h",
        "\x1b[0m\x1b[?2004h",
        "\x1b]0;title\x07",
        "\\x1b[1m",
        "\\e[0m",
    ],
)
def test_prompt_after_terminal_escapes(prefix: str) -> None:
    caps = capture.capture([seg(f"{prefix}mnunez@workbox:~/repo$ ls", zone="machine")])
    assert [a.value for a in caps.accounts] == ["mnunez"]
    assert [h.value for h in caps.hosts] == ["workbox"]


# --- M3.8 review round 2 -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("I'm Ana Ruiz Thanks Bob", ["Ana Ruiz"]),
        ("Hi, I'm Ana Ruiz Can Bob join?", ["Ana Ruiz"]),
        ("Soy Ana Ruiz Gracias Bob", ["Ana Ruiz"]),
        ("I am Ana Ruiz Monday.", ["Ana Ruiz"]),
        ("Hi, I'm Ana Ruiz Spanish teacher.", ["Ana Ruiz"]),
        ("Soy Ana Ruiz Lunes y Martes.", ["Ana Ruiz"]),
        ("I'm Marta Núñez January intern.", ["Marta Núñez"]),
    ],
)
def test_weak_intro_falls_back_to_longest_acceptable_prefix(text: str, expected: list[str]) -> None:
    assert names(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("my name is Ana Ruiz Thanks Bob", ["Ana Ruiz"]),
        ("my name is Ana Ruiz Hello Bob", ["Ana Ruiz"]),
        ("my name is Ana Ruiz Gracias Bob", ["Ana Ruiz"]),
        ("my name is Ana Ruiz Today Bob is out", ["Ana Ruiz"]),
        ("my name is Jo Can Park", ["Jo Can Park"]),
        ("my name is Ana Will Smith", ["Ana Will Smith"]),
        ("my name is Ana Ruiz Monday", ["Ana Ruiz"]),
        ("my name is Ana Ruiz Spanish", ["Ana Ruiz"]),
        ("my name is Ana Ruiz Gil Monday", ["Ana Ruiz Gil"]),
        ("me llamo Marta Domingo Núñez", ["Marta Domingo Núñez"]),
        ("Je m'appelle Marta Lundi Matin.", ["Marta"]),
        ("my name is Ingeniero De Software Thanks Bob", []),
    ],
)
def test_strong_intro_never_extends_past_greetings_or_trailing_stops(
    text: str, expected: list[str]
) -> None:
    assert names(text) == expected


@pytest.mark.parametrize(
    "line",
    [
        "\x1b[01;32mmnunez@workbox\x1b[00m:\x1b[01;34m~/repo\x1b[00m$ ls",
        "\\u001b[01;32mmnunez@workbox\\u001b[00m:\\u001b[01;34m~/repo\\u001b[00m$ ls",
        "\x1b]0;mnunez@workbox: ~/repo\x07",
        "\\u001b]0;mnunez@workbox: ~/repo\\u0007",
        "\x1b]2;mnunez@workbox: ~/repo\x1b\\",
        "\\x1b]0;mnunez@workbox: ~/repo\\a",
        "\x1b[32mmnunez@workbox \x1b[35mMINGW64 \x1b[33m~/repo\x1b[0m",
    ],
)
def test_coloured_and_title_prompts_are_captured(line: str) -> None:
    caps = capture.capture([seg(line, zone="machine")])
    assert [a.value for a in caps.accounts] == ["mnunez"]
    assert [h.value for h in caps.hosts] == ["workbox"]


# --- M3.9 registry gaps ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("my name is Ana Ruiz Can Bob join", ["Ana Ruiz"]),
        ("my name is Ana Ruiz Will Bob come", ["Ana Ruiz"]),
        ("me llamo Ana Ruiz Can Bob", ["Ana Ruiz"]),
        ("my name is Jo Can Park", ["Jo Can Park"]),
        ("my name is Ana Will Smith", ["Ana Will Smith"]),
        ("I'm Ana Ruiz Can Bob join?", ["Ana Ruiz"]),
    ],
)
def test_name_starter_after_two_name_words_ends_intro(text: str, expected: list[str]) -> None:
    assert names(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("my name is Julio Ruiz", ["Julio Ruiz"]),
        ("me llamo Domingo Gil", ["Domingo Gil"]),
        ("me llamo Germán Ruiz", ["Germán Ruiz"]),
        ("je m'appelle Julio Ruiz.", ["Julio Ruiz"]),
        ("ich heiße Domingo Gil", ["Domingo Gil"]),
        ("mi chiamo Domingo Gil", ["Domingo Gil"]),
        ("meu nome é Julio Ruiz", ["Julio Ruiz"]),
        ("mijn naam is Julio Ruiz", ["Julio Ruiz"]),
        ("call me Julio Ruiz", ["Julio Ruiz"]),
        ("my name is Julio Ruiz Can Bob join", ["Julio Ruiz"]),
        ("my name is Julio Ruiz Monday", ["Julio Ruiz"]),
        ("my name is Domingo", []),
        ("my name is Monday Morning", []),
        ("my name is Julio Can Park", []),
        ("my name is Claude Ruiz", []),
        ("I'm Julio Ruiz", []),
        ("Soy Domingo Gil", []),
        ("Hi Julio Ruiz,", []),
    ],
)
def test_calendar_first_word_in_strong_intro(text: str, expected: list[str]) -> None:
    assert names(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("I'm Ana Abril Gil", ["Ana Abril Gil"]),
        ("Soy Marta Domingo Núñez.", ["Marta Domingo Núñez"]),
        ("Je suis Ana Abril Gil", ["Ana Abril Gil"]),
        ("I'm Ana Abril Gil Monday", ["Ana Abril Gil"]),
        ("I'm Ana Abril Gil Thanks Bob", ["Ana Abril Gil"]),
        ("I'm Ana Abril", []),
        ("I'm Ana Monday Morning", []),
        ("I'm Back Monday Morning.", []),
        ("I'm Ana Team Gil", []),
    ],
)
def test_weak_intro_keeps_calendar_middle_name(text: str, expected: list[str]) -> None:
    assert names(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Hi Jo Park,", ["Jo Park"]),
        ("Thanks, Jo Park", ["Jo Park"]),
        ("Regards,\nJo Park", ["Jo Park"]),
        ("I spoke with Dr. Jo Park yesterday", ["Jo Park"]),
        ("Hi Team Lead,", []),
        ("Thanks Mark Down", []),
        ("Hi Python Team,", []),
        ("Best,\nAcme Support", []),
        ("Thank you Very Much.", []),
        ("Hi Jo Park Can,", []),
        ("Regards,\nJo Park Lee", ["Jo Park Lee"]),
        ("Regards,\nJo Park Lee Ruiz", []),
        ("Hi Bob Lane,", ["Bob Lane"]),
    ],
)
def test_weak_rules_accept_common_later_words(text: str, expected: list[str]) -> None:
    assert names(text) == expected


def test_common_later_words_mark_the_candidate() -> None:
    caps = capture.capture([seg("Hi Jo Park,\nHi Bob Lane,")])
    assert [(c.name, c.cap_common) for c in caps.names] == [
        ("Jo Park", True),
        ("Bob Lane", False),
    ]


@pytest.mark.parametrize(
    "line",
    [
        "$ ssh mnunez@workbox",
        "ssh -p 22 mnunez@workbox",
        "ssh -v -i ~/.ssh/id_ed25519 mnunez@workbox uptime",
        "run `ssh mnunez@workbox` first",
        "scp file mnunez@workbox:/tmp",
        "scp mnunez@workbox:/var/log/x.log .",
        "sftp mnunez@workbox",
        "rsync -av src/ mnunez@workbox:/dst",
        "mosh mnunez@workbox",
        "$ mosh -p 60001 mnunez@workbox",
        "  mnunez@workbox:~$ ls",
        "\tmnunez@workbox:~/repo$ make",
        "\\033]0;mnunez@workbox: ~/repo\\007",
        "\x1b]1;mnunez@workbox: ~\x07",
        "\x1b]0;mnunez@workbox\x07",
        "\x1b]2;mnunez@workbox vim\x07",
        "\\033]0;title\\007mnunez@workbox:~$ ls",
    ],
)
def test_ssh_indented_and_title_prompts_are_captured(line: str) -> None:
    assert accounts(line) == ["mnunez"]
    assert hosts(line) == ["workbox"]


@pytest.mark.parametrize(
    ("line", "account"),
    [
        ("ssh mnunez@10.0.0.5", "mnunez"),
        ("ssh mnunez@workbox.example.com", "mnunez"),
    ],
)
def test_ssh_dotted_host_gives_account_only(line: str, account: str) -> None:
    assert accounts(line) == [account]
    assert hosts(line) == []


@pytest.mark.parametrize(
    "text",
    [
        "Use ssh with a key, not a password.",
        "ssh is great, mail bob@workbox now",
        "openssh mnunez@workbox",
        "scp file.txt server:/tmp",
        "mail ana@example.com: hi",
    ],
)
def test_ssh_prose_is_not_a_target(text: str) -> None:
    assert accounts(text) == []


@pytest.mark.parametrize(
    ("line", "account"),
    [
        ("C:\\Users\\Marta Núñez   <DIR>", "Marta Núñez"),
        ("C:\\Users\\Marta Núñez 2 Dir(s)", "Marta Núñez"),
        ("C:\\Users\\Marta Núñez (copy)", "Marta Núñez"),
        ("error at C:\\Users\\Marta Núñez is my profile line 3", "Marta Núñez"),
        ("C:\\Users\\Marta Núñez Desktop", "Marta Núñez"),
        ("C:\\Users\\Marta Núñez Documentos", "Marta Núñez"),
        ("C:\\Users\\Marta Núñez Téléchargements", "Marta Núñez"),
        ("C:\\Users\\Marta Núñez Saved Games", "Marta Núñez"),
        ("C:\\Users\\Marta Núñez OneDrive, ok", "Marta Núñez"),
        ("C:\\Users\\Marta Núñez Desktop\\x", "Marta Núñez"),
        ("C:\\Users\\Marta Saved Núñez", "Marta Saved Núñez"),
        ("C:\\Users\\mnunez   <DIR>", "mnunez"),
        ("C:\\Users\\mnunez Desktop", "mnunez"),
    ],
)
def test_profile_stops_at_dir_listing_and_folder_names(line: str, account: str) -> None:
    assert accounts(line) == [account]


# --- M3.9 review round 1 -----------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "scp is ok but bob@workbox: hi",
        "If scp fails, email jdoe@example.com\nThen jdoe can help.",
        "rsync is slow, ask bob@workbox later",
        "sftp access: mail jo@box now",
        "run scp file mnunez@workbox:/tmp",
        "ssh is great, mail bob@workbox now",
    ],
)
def test_copy_command_prose_registers_nothing(text: str) -> None:
    assert accounts(text) == []
    assert hosts(text) == []


@pytest.mark.parametrize(
    "line",
    [
        "scp ./a.txt mnunez@workbox:/tmp",
        "$ scp -P 2222 -r dir/ mnunez@workbox:~/x",
        "% rsync -av --delete src/ mnunez@workbox:/dst",
        "> sftp -i ~/.ssh/key mnunez@workbox",
        "[jo@box repo]$ scp mnunez@workbox:/var/x .",
        "PS C:\\repo> scp C:\\x.txt mnunez@workbox:/tmp",
    ],
)
def test_copy_command_at_line_start_with_paths_is_captured(line: str) -> None:
    assert "mnunez" in accounts(line)
    assert "workbox" in hosts(line)


@pytest.mark.parametrize(
    "text",
    [
        "Thanks Bob Great!",
        "Thanks Ana Perfect.",
        "Hi Ana Super,",
        "Thanks Bob Nice.",
        "Hi Jo Fine,",
    ],
)
def test_evaluative_word_is_not_a_surname(text: str) -> None:
    assert names(text) == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Hi Jo Park,", ["Jo Park"]),
        ("Regards,\nBob Brown", ["Bob Brown"]),
        ("Dr. Ana Klein said so", ["Ana Klein"]),
        ("Hola Pieter del Campo,", ["Pieter del Campo"]),
    ],
)
def test_curated_common_surnames_are_accepted(text: str, expected: list[str]) -> None:
    assert names(text) == expected


@pytest.mark.parametrize(
    ("line", "account"),
    [
        ("C:\\Users\\Bob Then Alice ran it again today ok", "Bob"),
        ("C:\\Users\\Jo Park", "Jo Park"),
        ("C:\\Users\\Ana Links Ruiz", "Ana Links Ruiz"),
        ("C:\\Users\\Marta Núñez Desktop", "Marta Núñez"),
        ("C:\\Users\\Marta Núñez Desktop 2 Dir(s)", "Marta Núñez"),
        ("Directory of C:\\Users\\Ana De La Cruz", "Ana De La Cruz"),
    ],
)
def test_profile_extra_words_must_be_uncommon_or_surnames(line: str, account: str) -> None:
    assert accounts(line) == [account]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("I'm Ana French Toast", []),
        ("I'm Ana English Gil", []),
        ("I'm Ana Abril Gil", ["Ana Abril Gil"]),
    ],
)
def test_weak_middle_exception_is_weekdays_and_months_only(text: str, expected: list[str]) -> None:
    assert names(text) == expected


# --- M3.9 review round 2 -----------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "run `scp f.txt mnunez@workbox:/tmp` first",
        "`rsync -av src/ mnunez@workbox:/dst`",
        "cd /tmp && scp f.txt mnunez@workbox:/tmp",
        "sudo rsync -av src/ mnunez@workbox:/dst",
        "1. scp f.txt mnunez@workbox:/tmp",
        "- rsync -av src/ mnunez@workbox:/dst",
        "(venv) $ scp f.txt mnunez@workbox:/tmp",
        "ana@Anas-MacBook-Pro ~ % scp f.txt mnunez@workbox:/tmp",
        "C:\\repo>scp f.txt mnunez@workbox:/tmp",
        "x || scp f.txt mnunez@workbox:/tmp",
        "make; scp f.txt mnunez@workbox:/tmp",
        "cat x | rsync -av src/ mnunez@workbox:/dst",
        "(scp f.txt mnunez@workbox:/tmp)",
        "* scp f.txt mnunez@workbox:/tmp",
        "+ scp f.txt mnunez@workbox:/tmp",
        "2) scp f.txt mnunez@workbox:/tmp",
        "> scp f.txt mnunez@workbox:/tmp",
        "# scp a.b mnunez@workbox now",
    ],
)
def test_copy_command_after_shell_separators_and_prompts(line: str) -> None:
    assert "mnunez" in accounts(line)
    assert "workbox" in hosts(line)


def test_copy_command_after_zsh_prompt_keeps_prompt_too() -> None:
    line = "ana@Anas-MacBook-Pro ~ % scp f.txt mnunez@workbox:/tmp"
    assert accounts(line) == ["ana", "mnunez"]
    assert hosts(line) == ["Anas-MacBook-Pro", "workbox"]


@pytest.mark.parametrize(
    "text",
    [
        "scp e.g. bob@workbox now",
        "# scp vs. bob@workbox later",
        "scp etc. bob@workbox:/x",
        "scp is ok but bob@workbox: hi",
        "If scp fails, email jdoe@example.com\nThen jdoe can help.",
        "rsync is slow, ask bob@workbox later",
        "sftp access: mail jo@box now",
        "costs 5% scp is ok but bob@workbox: hi",
    ],
)
def test_copy_command_abbreviations_and_prose_capture_nothing(text: str) -> None:
    assert accounts(text) == []
    assert hosts(text) == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Thanks Ana Bravo!", ["Ana Bravo"]),
        ("Regards,\nJo Read", ["Jo Read"]),
        ("Hallo Jo Winter,", ["Jo Winter"]),
        ("Hi Jo Park,", ["Jo Park"]),
    ],
)
def test_no_alias_surnames_still_register_the_name(text: str, expected: list[str]) -> None:
    assert names(text) == expected


# --- escape view (docs/specs/eval-findings.md, C) -----------------------------------------


def _escape_inputs() -> list[str]:
    import json

    from piigex.transcript import formats

    bodies = [
        "    17\tAna Ruiz <ar@example.com>\n     3\tAli Demir <ali@example.com>\n",
        "    17\tAna Ruiz\n     3\tAli Demir",
        "    17\tAna Ruiz <ar@example.com>\n     3\tAli Demir <ali@example.com>",
        "Attendees:\n- Will Hartley\n- Ion Popescu",
        "    3\tAli Demir <ali@example.com>",
        '"Ali Demir" <ali@example.com>\n',
        "Author: Ali Demir <ali@example.com>\\nDate: x\n",
    ]
    out: list[str] = []
    for b in bodies:
        doc = json.dumps({"type": "function_call_output", "output": json.dumps({"output": b})})
        out.extend(s.text for s in formats.read_segments(doc, "json"))
    out.append(
        '{"output": "    17\\tAna Ruiz <ar@example.com>\\n     3\\tAli Demir <ali@example.com>\\n'
    )
    return out


def _assert_aligned(text: str, view: str) -> None:
    assert len(view) == len(text)
    i = 0
    while i < len(text):
        if text[i] == "\\" and i + 1 < len(text):
            if text[i + 1] not in 'ntr"':
                assert view[i : i + 2] == text[i : i + 2]
            i += 2
            continue
        if text[i] != '"':
            assert view[i] == text[i], i
        i += 1


@pytest.mark.parametrize("text", _escape_inputs() + _ADVERSARIAL, ids=lambda t: t[:12])
def test_escape_view_keeps_every_offset(text: str) -> None:
    view = capture._escape_view(seg(text)).text
    _assert_aligned(text, view)


def test_escape_view_exact() -> None:
    text = '{"output": "    3\\tAli \\"D\\" <a@b.c>\\n"}'
    assert capture._escape_view(seg(text)).text == '{"output": \n    3\t Ali  "D " <a@b.c> \n\n}'


@pytest.mark.parametrize(
    "text",
    [
        "no escapes here",
        '{"author": "Ana Ruiz"}',
        '{\n  "author": "Ana Ruiz"\n}',
        '"a\\\\nb"',
    ],
)
def test_escape_view_leaves_literals_without_escapes(text: str) -> None:
    assert capture._escape_view(seg(text)).text == text
