from __future__ import annotations

import gc
import json
import re
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import pytest

from piigex.core import Scrubber
from piigex.detectors import get_registry
from piigex.tokens import TokenMap
from piigex.transcript import capture
from piigex.transcript.capture import SelfIdentity
from piigex.transcript.redactor import TranscriptRedactor
from piigex.transcript.registry import (
    ENCODED_ONLY_NOTE,
    MAP_WARNING,
    REGISTRY_KINDS,
    TOKEN_RE,
    Registry,
    ValueStore,
)
from piigex.transcript.segments import Segment, Zone

# All names, accounts and hosts below are fictional.

FIXTURE = Path(__file__).parent / "fixtures" / "transcript_no_people.txt"


def seg(
    text: str, index: int = 0, zone: Zone = "conversation", key_path: tuple[str | int, ...] = ()
) -> Segment:
    return Segment(index, text, zone, key_path, False, False)


def segs(*texts: str, zone: Zone = "conversation") -> list[Segment]:
    return [seg(t, i, zone) for i, t in enumerate(texts)]


def plain_segments(text: str) -> list[Segment]:
    out: list[Segment] = []
    buf: list[str] = []
    fenced = False
    for line in text.split("\n"):
        if line.startswith("```"):
            if fenced:
                buf.append(line)
                out.append(seg("\n".join(buf), len(out), "machine"))
                buf = []
                fenced = False
                continue
            if buf:
                out.append(seg("\n".join(buf), len(out), "conversation"))
            buf = [line]
            fenced = True
            continue
        buf.append(line)
    if buf:
        out.append(seg("\n".join(buf), len(out), "machine" if fenced else "conversation"))
    return out


class Run:
    def __init__(self, reg: Registry, scrubber: Scrubber | None = None) -> None:
        self.reg = reg
        self.tm = TokenMap()
        self.values = ValueStore()
        self.scrubber = scrubber or Scrubber(stable_tokens=True)

    def __call__(self, text: str) -> str:
        return self.reg.redact(text, self.tm, self.scrubber, self.values)


def build(texts: Sequence[str] = (), *, zone: Zone = "conversation", **kwargs: object) -> Registry:
    return Registry.build(segs(*texts, zone=zone), **kwargs)  # type: ignore[arg-type]


def person_names(reg: Registry) -> list[str]:
    return [p.name for p in reg.persons]


# --- merging -----------------------------------------------------------------------------


def test_single_word_attaches_to_unique_multi_word_person() -> None:
    reg = build(["Hi Ana,", "my name is Ana Ruiz"])
    assert person_names(reg) == ["Ana Ruiz"]


def test_single_word_shared_by_two_persons_stays_shared() -> None:
    reg = build(["Hi Ana,"], names=["Ana Ruiz", "Ana Gil"])
    assert person_names(reg) == ["Ana Ruiz", "Ana Gil"]


def test_single_word_without_match_becomes_person() -> None:
    reg = build(["Hi Bob,", "my name is Ana Ruiz"])
    assert person_names(reg) == ["Ana Ruiz", "Bob"]


def test_grouping_is_accent_and_case_folded_and_seed_wins() -> None:
    reg = build(["my name is Marta Nunez", "Dear Marta Núñez,"], names=["Marta Núñez"])
    assert person_names(reg) == ["Marta Núñez"]
    assert reg.persons[0].seed


def test_canonical_prefers_strong_over_confirm() -> None:
    reg = build(["mail marta.nunez@example.com", "later: my name is Marta Núñez"])
    assert person_names(reg) == ["Marta Núñez"]


def test_registration_order_seeds_then_self_then_document(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        capture, "read_self_identity", lambda: SelfIdentity("Jo Park", None, None, ())
    )
    reg = build(["my name is Ana Gil"], names=["Bob Lane"], self_identity=True)
    assert person_names(reg) == ["Bob Lane", "Jo Park", "Ana Gil"]


# --- propagation -------------------------------------------------------------------------


def test_propagation_forms() -> None:
    reg = build(["my name is Marta Núñez"])
    run = Run(reg)
    out = run(
        "Marta Núñez, Marta, Núñez, marta, Marta's, Nunez, MARTA NÚÑEZ, NUNEZ, "
        "Marta_Nunez_CV.pdf, marta.nunez, MartaNunez, marta-núñez, Marta  Núñez"
    )
    assert re.sub(r"\{\{PERSON_1\}\}", "P", out) == (
        "P, P, P, P, P's, P, P, P, P_CV.pdf, P, P, P, P"
    )


def test_boundaries_are_letters_and_digits_only() -> None:
    run = Run(build(["my name is Marta Núñez"]))
    assert run("Martaxyz Marta2 xMarta Marta_CV") == "Martaxyz Marta2 xMarta {{PERSON_1}}_CV"


def test_lexicon_first_name_not_spread_unless_seeded() -> None:
    run = Run(build(["my name is Grace Núñez"]))
    assert run("Grace said grace, Núñez agreed") == "Grace said grace, {{PERSON_1}} agreed"
    seeded = Run(build([], names=["Grace Núñez"]))
    assert seeded("Grace said grace") == "{{PERSON_1}} said grace"


def test_two_letter_alias_is_case_sensitive() -> None:
    run = Run(build([], names=["Jo Park"]))
    assert run("Jo and JO and jo; Park and park") == (
        "{{PERSON_1}} and {{PERSON_1}} and jo; {{PERSON_1}} and park"
    )


def test_single_word_lexicon_person_is_capitalized_only() -> None:
    run = Run(build(["my name is Mark"]))
    assert run("Mark will mark it") == "{{PERSON_1}} will mark it"


def test_particle_last_name_group() -> None:
    reg = build([], names=["Juan de la Cruz"])
    assert reg.persons[0].aliases == ("Juan", "de la Cruz", "Cruz")
    assert Run(reg)("ask de la Cruz or Juan") == "ask {{PERSON_1}} or {{PERSON_1}}"
    assert Run(reg)("ask Cruz or CRUZ") == "ask {{PERSON_1}} or {{PERSON_1}}"


def test_ambiguous_first_name_uses_recency() -> None:
    run = Run(build([], names=["Ana Ruiz", "Ana Gil"]))
    assert run("Ana first") == "{{PERSON_1}} first"
    assert run("then Ana Gil spoke") == "then {{PERSON_2}} spoke"
    assert run("and Ana agreed") == "and {{PERSON_2}} agreed"
    assert run("Ruiz replied, Ana nodded") == "{{PERSON_1}} replied, {{PERSON_1}} nodded"


def test_speaker_labels_redacted_in_plain_text() -> None:
    text = "Marta: hi\nBob: hey\nMarta: ok\nBob: sure\nUser: and me"
    run = Run(Registry.build([seg(text)]))
    assert run(text) == (
        "{{PERSON_1}}: hi\n{{PERSON_2}}: hey\n{{PERSON_1}}: ok\n{{PERSON_2}}: sure\nUser: and me"
    )


def test_mailbox_confirmed_by_capitalized_word() -> None:
    reg = build(["contact ana.ruiz@example.com", "Ana will reply"])
    assert person_names(reg) == ["Ana Ruiz"]
    assert build(["contact ana.ruiz@example.com"]).persons == []
    assert build(["write info.sales@example.com, Info desk"]).persons == []


def test_mailbox_confirmed_by_existing_person() -> None:
    reg = build(["contact ana.ruiz@example.com", "Hi, my name is Ana Gil"])
    assert person_names(reg) == ["Ana Ruiz", "Ana Gil"]


# --- composition -------------------------------------------------------------------------


def test_scrubber_spans_win_and_use_shared_token_map() -> None:
    run = Run(build(["my name is Marta Núñez"]))
    out = run("Marta: marta.nunez@example.com, DNI 12345678Z, again marta.nunez@example.com")
    assert out == "{{PERSON_1}}: {{EMAIL_1}}, DNI {{ES_DNI_1}}, again {{EMAIL_1}}"
    assert run.values.get("{{ES_DNI_1}}") is not None


def test_existing_tokens_are_not_touched() -> None:
    run = Run(build([], names=["Marta Núñez"]))
    assert run("{{PERSON_1}} and Marta") == "{{PERSON_1}} and {{PERSON_1}}"


def test_empty_text() -> None:
    assert Run(build([]))("") == ""


def test_account_beats_person_at_same_span() -> None:
    reg = build([r"C:\Users\mnunez\x"], names=["Marta Núñez"])
    assert reg.accounts[0].person == 0
    assert Run(reg)(r"C:\Users\mnunez\x mnunez") == (r"C:\Users\{{USER_1}}\x {{USER_1}}")
    reg = build([r"C:\Users\marta\x"], names=["Marta Núñez"])
    assert reg.accounts[0].person == 0
    assert Run(reg)(r"C:\Users\marta\x Marta") == (r"C:\Users\{{USER_1}}\x {{PERSON_1}}")


# --- accounts and hosts ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (r"C:\Users\mnunez\repo", r"C:\Users\{{USER_1}}\repo"),
        (r"C:\\Users\\mnunez\\repo", r"C:\\Users\\{{USER_1}}\\repo"),
        ("file:///c%3A/Users/mnunez/repo", "file:///c%3A/Users/{{USER_1}}/repo"),
        ("C%3A%5CUsers%5Cmnunez%5Crepo", "C%3A%5CUsers%5C{{USER_1}}%5Crepo"),
        ("/home/mnunez/repo", "/home/{{USER_1}}/repo"),
        ("/Users/mnunez/repo", "/Users/{{USER_1}}/repo"),
        ("PS C:\\Users\\mnunez> dir", "PS C:\\Users\\{{USER_1}}> dir"),
        (
            "mnunez@workbox:~/repo$ ls",
            "{{USER_1}}@{{HOST_1}}:~/repo$ ls",
        ),
        ("12345+mnunez@users.noreply.github.com", "{{EMAIL_1}}"),
    ],
)
def test_account_redaction_in_context(text: str, expected: str) -> None:
    run = Run(build([text], zone="machine"))
    assert run(text) == expected
    assert run.reg.audit(run(text)) == 0


def test_noreply_handle_spreads_when_email_detector_is_off() -> None:
    text = "12345+mnunez@users.noreply.github.com"
    reg = build([text], zone="machine")
    run = Run(reg, Scrubber(detectors=[], stable_tokens=True))
    assert run(text) == "12345+{{USER_1}}@users.noreply.github.com"


def test_unlinked_account_spreads_when_long_and_not_common() -> None:
    run = Run(build(["/home/mnunez/x"], zone="machine"))
    assert run("ask mnunez or MNUNEZ") == "ask {{USER_1}} or {{USER_1}}"


def test_short_account_not_spread() -> None:
    reg = build([r"C:\\Users\\bob\\.claude\\projects\\c--Users-bob-repo"], zone="machine")
    run = Run(reg)
    assert run(r"C:\\Users\\bob\\.claude\\projects\\c--Users-bob-repo, bob said") == (
        r"C:\\Users\\{{USER_1}}\\.claude\\projects\\c--Users-{{USER_1}}-repo, bob said"
    )
    assert not reg.accounts[0].spread


def test_lexicon_account_in_encoded_path() -> None:
    run = Run(build(["/Users/mark/x", "projects/-Users-mark-dev/a.jsonl"], zone="machine"))
    assert run("projects/-Users-mark-dev/a.jsonl and mark") == (
        "projects/-Users-{{USER_1}}-dev/a.jsonl and mark"
    )


def test_home_two_letter_account() -> None:
    run = Run(build(["cd /home/jo/"], zone="machine"))
    assert run("cd /home/jo/ && jo") == "cd /home/{{USER_1}}/ && jo"


@pytest.mark.parametrize(
    "text", [r"C:\Users\Public\x", "/home/runner/work", "/Users/admin/x", "/home/dev/x"]
)
def test_excluded_generic_accounts(text: str) -> None:
    reg = build([text], zone="machine")
    assert reg.accounts == []
    assert Run(reg)(text) == text


def test_zsh_prompt_registers_account_host_and_person() -> None:
    line = "ana@Anas-MacBook-Pro ~ % ls"
    reg = build([line], zone="machine")
    assert [a.value for a in reg.accounts] == ["ana"]
    assert [h.value for h in reg.hosts] == ["Anas-MacBook-Pro"]
    assert person_names(reg) == ["Ana"]
    assert reg.accounts[0].person == 0
    run = Run(reg)
    assert run(line) == "{{USER_1}}@{{HOST_1}} ~ % ls"


def test_mac_users_path_links_to_person_in_prose() -> None:
    reg = build(["/Users/ana/repo", "Hi, my name is Ana Ruiz."])
    run = Run(reg)
    assert run("/Users/ana/repo") == "/Users/{{USER_1}}/repo"
    assert run("Ana Ruiz wrote it") == "{{PERSON_1}} wrote it"
    tokens = run.values.to_map()["tokens"]
    assert [t for t in tokens if "PERSON" in t] == ["{{PERSON_1}}"]
    assert tokens["{{USER_1}}"] == {"kind": "user", "value": "ana", "person": "{{PERSON_1}}"}


def test_account_linked_by_initial_and_last() -> None:
    reg = build([r"C:\Users\aruiz\x"], names=["Ana Ruiz"])
    assert reg.accounts[0].person == 0
    assert Run(reg)("aruiz here") == "{{USER_1}} here"


def test_account_matching_two_persons_stays_unlinked() -> None:
    reg = build(["/home/ana/x"], names=["Ana Ruiz", "Ana Gil"])
    assert reg.accounts[0].person is None
    assert Run(reg)("/home/ana/x") == "/home/{{USER_1}}/x"
    reg = build(["/home/aruiz/x"], names=["Ana Ruiz", "Ana Ruiz-Gil"])
    assert reg.accounts[0].person == 0


def test_git_remote_registers_nothing_by_default() -> None:
    reg = build(["git@github.com:org/repo", "https://github.com/someorg/tool"], zone="machine")
    assert reg.accounts == []
    assert reg.hosts == []


def test_git_remote_owner_matching_identity() -> None:
    reg = build(
        ["/home/mnunez/x", "git@github.com:mnunez/repo.git", "https://gitlab.com/ana-ruiz/x"],
        zone="machine",
        names=["Ana Ruiz"],
    )
    assert [a.value for a in reg.accounts] == ["mnunez", "ana-ruiz"]
    assert reg.accounts[1].person == 0
    run = Run(reg, Scrubber(detectors=[], stable_tokens=True))
    assert run("git@github.com:mnunez/repo.git") == "git@github.com:{{USER_1}}/repo.git"
    assert run("https://gitlab.com/ana-ruiz/x") == "https://gitlab.com/{{USER_2}}/x"


def test_git_remote_owner_alias_of_existing_account() -> None:
    reg = build(["/home/anaruiz/x", "https://github.com/Ana-Ruiz/x"], zone="machine")
    assert [a.value for a in reg.accounts] == ["anaruiz"]
    run = Run(reg, Scrubber(detectors=[], stable_tokens=True))
    assert run("https://github.com/Ana-Ruiz/x") == "https://github.com/{{USER_1}}/x"


def test_redact_remotes_registers_all_owners() -> None:
    reg = build(["https://github.com/someorg/tool"], zone="machine", redact_remotes=True)
    assert [a.value for a in reg.accounts] == ["someorg"]


def test_windows_and_suffix_hosts_spread() -> None:
    reg = build(["on DESKTOP-AB12CD3 and nas.home.arpa"], zone="machine")
    run = Run(reg)
    assert run("DESKTOP-AB12CD3 nas.home.arpa desktop-ab12cd3") == (
        "{{HOST_1}} {{HOST_2}} {{HOST_1}}"
    )


def test_prompt_host_spread_rules() -> None:
    reg = build(["mnunez@server:~$ ls", "mnunez@workbox:~$ ls"], zone="machine")
    run = Run(reg)
    assert {h.value: h.spread for h in reg.hosts} == {"server": False, "workbox": True}
    assert run("server workbox") == "server {{HOST_1}}"
    assert run("mnunez@server:~$ ls") == "{{USER_1}}@{{HOST_2}}:~$ ls"


def test_suffix_host_shares_token_with_prompt_host() -> None:
    reg = build(["mnunez@workbox:~$ ls", "ping workbox.local"], zone="machine")
    run = Run(reg)
    assert run("workbox.local and workbox") == "{{HOST_1}} and {{HOST_1}}"


def test_excluded_hosts() -> None:
    reg = build(
        ["root@localhost:~# ls", "x@codespaces-abc123:~$ ls", "y@ubuntu:/# ls"], zone="machine"
    )
    assert reg.hosts == []


# --- self identity -----------------------------------------------------------------------


def test_self_identity_mocked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        capture,
        "read_self_identity",
        lambda: SelfIdentity("Marta Núñez", "mnunez", "DESKTOP-AB12CD3", ()),
    )
    reg = build(["nothing here"], self_identity=True)
    assert person_names(reg) == ["Marta Núñez"]
    assert reg.persons[0].seed
    assert reg.accounts[0].person == 0
    assert reg.hosts[0].spread
    run = Run(reg)
    assert run(r"Marta at C:\Users\mnunez on DESKTOP-AB12CD3") == (
        r"{{PERSON_1}} at C:\Users\{{USER_1}} on {{HOST_1}}"
    )


def test_self_identity_git_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        capture,
        "read_self_identity",
        lambda: SelfIdentity(None, "root", "workbox", ("self: git is not available",)),
    )
    reg = build(["x"], self_identity=True)
    assert reg.persons == []
    assert reg.accounts == []
    assert [h.value for h in reg.hosts] == ["workbox"]
    assert "self: git is not available" in reg.notes
    assert any("generic account" in n for n in reg.notes)


def test_self_identity_off_reads_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom() -> SelfIdentity:
        raise AssertionError("must not be called")

    monkeypatch.setattr(capture, "read_self_identity", boom)
    assert build(["x"]).persons == []


# --- regressions -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "**Pros:** fast\n**Cons:** slow\n**Pros:** cheap\n**Cons:** ugly",
        "Server: up\nClient: down\nServer: up\nClient: down",
        "I'm Spanish.",
        "I'm Using Windows",
        "soy Programador.",
        "Error: x\nError: y\nNote: z\nNote: w",
        "write to info.sales@example.com, Info desk",
        "git@github.com:org/repo",
    ],
)
def test_regressions_register_nothing(text: str) -> None:
    reg = build([text])
    assert (reg.persons, reg.accounts, reg.hosts) == ([], [], [])


def test_cue_inside_tool_result_registers_nothing() -> None:
    reg = build(["my name is Marta Núñez", "Hi Ana,"], zone="machine")
    assert reg.persons == []


# --- audit -------------------------------------------------------------------------------


def test_audit_counts_leaks_outside_tokens() -> None:
    reg = build(["my name is Marta Núñez", "/home/mnunez/x", "on DESKTOP-AB12CD3"])
    run = Run(reg)
    raw = "Marta at /home/mnunez/x on DESKTOP-AB12CD3, DNI 12345678Z"
    with pytest.raises(ValueError, match="Scrubber"):
        reg.audit(raw)
    out = run(raw)
    assert reg.audit(raw) == 4
    assert reg.audit(out) == 0
    assert reg.audit(out + " Núñez") == 1


def test_audit_without_scrubber() -> None:
    reg = build(["my name is Marta Núñez"])
    assert reg.audit("Marta 12345678Z", scrubber=Scrubber(detectors=[])) == 1
    assert reg.audit("Marta 12345678Z", scrubber=Scrubber()) == 2


def test_audit_zero_on_fixture_output() -> None:
    text = "\n".join(
        [
            "my name is Marta Núñez",
            r"C:\Users\mnunez\repo and c--Users-mnunez-repo",
            "ana@Anas-MacBook-Pro ~ % ls",
            "Marta_Nunez_CV.pdf marta.nunez@example.com MARTA mnunez",
        ]
    )
    reg = Registry.build([seg(text)])
    run = Run(reg)
    assert reg.audit(run(text)) == 0


# --- value store and token map -----------------------------------------------------------


def test_value_store_map_shape() -> None:
    reg = build(["my name is Marta Núñez", "/home/kpark9/x"])
    run = Run(reg)
    run("DNI 12345678Z, Marta, /home/kpark9/x, KPARK9, 12345678z")
    m = run.values.to_map()
    assert m["piigex_map"] == 1
    assert m["warning"] == MAP_WARNING
    assert list(m["tokens"]) == sorted(m["tokens"])
    assert m["tokens"]["{{PERSON_1}}"] == {
        "kind": "person",
        "value": "Marta Núñez",
        "aliases": ["Marta", "Núñez"],
    }
    assert m["tokens"]["{{USER_1}}"] == {"kind": "user", "value": "kpark9"}
    assert m["tokens"]["{{ES_DNI_1}}"]["value"] == "12345678Z"
    assert len(run.values) == 3
    assert "{{USER_1}}" in run.values


def test_registry_kinds_do_not_collide_with_detectors() -> None:
    dets = get_registry()
    assert not set(REGISTRY_KINDS) & set(dets)
    assert not set(REGISTRY_KINDS.values()) & {d.token for d in dets.values()}


def test_token_regex() -> None:
    assert TOKEN_RE.fullmatch("{{PERSON_12}}")
    assert not TOKEN_RE.fullmatch("{{person_1}}")


# --- determinism and false positives -----------------------------------------------------


def _redact_all(texts: Sequence[str]) -> tuple[list[str], str]:
    reg = Registry.build(segs(*texts), names=["Ana Ruiz"])
    run = Run(reg)
    out = [run(t) for t in texts]
    return out, json.dumps(run.values.to_map(), ensure_ascii=False, indent=2, sort_keys=True)


def test_determinism() -> None:
    texts = [
        "my name is Marta Núñez",
        "Hi Ana, /home/mnunez/x and C:\\Users\\bob\\y",
        "ana@Anas-MacBook-Pro ~ % ls",
        "DESKTOP-AB12CD3 Marta Ruiz Ana",
    ]
    assert _redact_all(texts) == _redact_all(texts)


def test_false_positive_corpus() -> None:
    text = FIXTURE.read_text(encoding="utf-8")
    turns = [ln for ln in text.splitlines() if ln.startswith(("User:", "Assistant:"))]
    assert len(turns) >= 50
    reg = Registry.build(plain_segments(text))
    assert reg.persons == []
    assert [a.value for a in reg.accounts if a.spread] == []
    run = Run(reg)
    out = "\n".join(run(s.text) for s in plain_segments(text))
    assert "PERSON_" not in out
    assert "USER_" not in out


# --- ReDoS -------------------------------------------------------------------------------


def test_alias_patterns_are_linear() -> None:
    seeds = [f"Name{chr(65 + i % 26)}x Surname{chr(65 + i // 26)}y" for i in range(60)]
    reg = build(
        ["/home/mnunez/x", "on DESKTOP-AB12CD3", "mnunez@workbox:~$ ls"],
        names=["Marta Núñez", "Jo Park", *seeds],
    )
    assert reg.patterns
    for pattern in reg.patterns:
        for text in [
            "Marta " * 8_333,
            "a" * 50_000,
            "Marta" * 10_000,
            "Marta \t" * 7_142,
            "Name" * 12_500,
            "x-" * 25_000,
            "\\n" * 25_000,
            "\\u00" * 12_500,
            "%2" * 25_000,
            "\\nMarta%20" * 5_000,
            "\\u201cNa" * 6_250,
            "\x1b[1m" * 10_000,
            "[1m" * 12_500,
            "\\x0" * 12_500,
            "%u00" * 12_500,
            "1m" * 25_000,
            "\x1b[0mMarta" * 5_000,
            "\x1b(" * 25_000,
            "?1" * 25_000,
            "\\U0001F60" * 5_000,
            "\\u001b7" * 7_142,
            "\x1b7Marta" * 5_000,
            "\\007Marta" * 5_000,
            "\\00" * 16_666,
        ]:
            start = time.perf_counter()
            for _ in pattern.finditer(text):
                pass
            assert time.perf_counter() - start < 1.0


def test_redact_is_fast_on_adversarial_input() -> None:
    reg = build(["/home/mnunez/x", "on DESKTOP-AB12CD3"], names=["Marta Núñez"])
    run = Run(reg, Scrubber(detectors=[], stable_tokens=True))
    text = "Marta mnunez " * 4_000
    start = time.perf_counter()
    out = run(text)
    assert time.perf_counter() - start < 1.0
    assert "Marta" not in out


# --- fix round 1 regressions -------------------------------------------------------------


def test_prompt_with_linked_user_keeps_host_context() -> None:
    line = "marta@lab:~/x$ ls"
    reg = build([line], names=["Marta Núñez"], zone="machine")
    run = Run(reg)
    out = run(line)
    assert out == "{{USER_1}}@{{HOST_1}}:~/x$ ls"
    assert reg.audit(out) == 0
    assert reg.audit("{{USER_1}}@lab:~/x$ ls") == 1


def test_prompt_host_with_alias_keeps_user_context() -> None:
    line = "bob@marta-pc:~/x$ ls"
    reg = build([line], names=["Marta Núñez"], zone="machine")
    run = Run(reg)
    out = run(line)
    assert out == "{{USER_1}}@{{PERSON_1}}-pc:~/x$ ls"
    assert reg.audit(out) == 0
    assert reg.audit("bob@{{PERSON_1}}-pc:~/x$ ls") == 0


@pytest.mark.parametrize(
    ("seed", "text"),
    [
        ("Jürgen Strauß", "JÜRGEN STRAUSS, Juergen Strauss, Jurgen, STRAUSS, Strauss"),
        ("Łukasz Wąs", "Lukasz Was, LUKASZ, łukasz, WĄS"),
        ("Søren Ødegård", "Soren Odegard, SØREN ØDEGÅRD, Ødegård, Odegard"),
    ],
)
def test_folding_and_all_caps_variants(seed: str, text: str) -> None:
    out = Run(build([], names=[seed]))(text)
    assert set(re.split(r"[ ,]+", out)) == {"{{PERSON_1}}"}


def test_nfd_forms_match() -> None:
    run = Run(build([], names=["Marta Núñez"]))
    assert run("Marta Nu\u0301n\u0303ez and /Users/x/Nu\u0301n\u0303ez_CV.pdf") == (
        "{{PERSON_1}} and /Users/x/{{PERSON_1}}_CV.pdf"
    )


def test_escaped_and_percent_encoded_person_aliases() -> None:
    run = Run(build([], names=["Marta Núñez"]))
    text = (
        "Marta N\\u00fa\\u00f1ez | N\\u00FA\\u00F1ez | Marta%20N%C3%BA%C3%B1ez"
        " | Marta+N%C3%BA%C3%B1ez | Marta_N%C3%BA%C3%B1ez.pdf"
    )
    assert run(text) == (
        "{{PERSON_1}} | {{PERSON_1}} | {{PERSON_1}} | {{PERSON_1}} | {{PERSON_1}}.pdf"
    )


def test_escaped_forms_of_non_ascii_account() -> None:
    reg = build([r"C:\Users\núñez99\x"], zone="machine")
    run = Run(reg)
    assert run("n\\u00fa\\u00f1ez99 and n%C3%BA%C3%B1ez99 and núñez99") == (
        "{{USER_1}} and {{USER_1}} and {{USER_1}}"
    )


def test_dotted_account_in_encoded_project_path() -> None:
    reg = build([r"C:\Users\m.qzlee\x", "C--Users-m-qzlee-repo"], zone="machine")
    assert [a.value for a in reg.accounts] == ["m.qzlee"]
    run = Run(reg)
    assert run("C--Users-m-qzlee-repo") == "C--Users-{{USER_1}}-repo"
    assert run(r"C:\Users\m.qzlee\x") == r"C:\Users\{{USER_1}}\x"


def test_encoded_path_before_windows_path_registers_once() -> None:
    reg = build(["C--Users-m-qzlee-repo", r"C:\Users\m.qzlee\x"], zone="machine")
    assert [a.value for a in reg.accounts] == ["m.qzlee"]


@pytest.mark.parametrize(
    "word",
    [
        "Errors",
        "Warnings",
        "Results",
        "Examples",
        "Owner",
        "Priority",
        "Severity",
        "Findings",
        "Verdict",
        "Reviewer",
        "Background",
        "Conclusion",
        "Coverage",
        "Phase",
        "Stage",
        "Timeline",
        "Rationale",
        "Skipped",
        "Regards",
        "Details",
        "Fixes",
        "Issues",
        "Decisions",
        "Updates",
        "Tasks",
        "Done",
        "Next",
        "Model",
        "Resumen",
        "Erreurs",
        "Fehler",
        "Riepilogo",
        "Resumo",
        "Samenvatting",
    ],
)
def test_section_labels_register_nothing(word: str) -> None:
    text = f"{word}: a\nScope: b\n{word}: c\nScope: d\nsome {word.lower()} here"
    reg = Registry.build([seg(text)])
    assert reg.persons == []
    assert Run(reg)(text) == text


def test_single_word_lexicon_like_person_never_matches_lowercase() -> None:
    run = Run(build([], names=["Builds"]))
    assert run("Builds and builds") == "{{PERSON_1}} and builds"


def test_windows_profile_with_domain_suffix() -> None:
    reg = build([r"C:\Users\qzlee.CORP\x"], zone="machine")
    assert [a.value for a in reg.accounts] == ["qzlee"]
    run = Run(reg)
    assert run(r"C:\Users\qzlee.CORP\x corp\qzlee CORP\\qzlee") == (
        r"C:\Users\{{USER_1}}\x corp\{{USER_1}} CORP\\{{USER_1}}"
    )


def test_domain_context_for_short_known_account() -> None:
    reg = build([r"C:\Users\qz.CORP\x"], zone="machine")
    run = Run(reg)
    assert run(r"corp\qz and CORP\\qz and qz") == r"corp\{{USER_1}} and CORP\\{{USER_1}} and qz"
    assert build([r"see corp\qzlee"], zone="machine").accounts == []


def test_windows_profile_with_space() -> None:
    reg = build([r"C:\Users\Qz Leeman\x"], zone="machine")
    assert [a.value for a in reg.accounts] == ["Qz Leeman"]
    run = Run(reg)
    assert run(r"C:\Users\Qz Leeman\x and Qz Leeman") == r"C:\Users\{{USER_1}}\x and {{USER_1}}"
    assert [a.value for a in build([r"C:\Users\qz and more"], zone="machine").accounts] == ["qz"]


def test_macos_data_volume_path() -> None:
    reg = build(["/System/Volumes/Data/Users/qz/x"], zone="machine")
    assert Run(reg)("/System/Volumes/Data/Users/qz/x") == (
        "/System/Volumes/Data/Users/{{USER_1}}/x"
    )


# --- structural values -------------------------------------------------------------------


def test_structural_value_replaced_only_on_exact_match() -> None:
    reg = build(["/home/mnunez/x", "on DESKTOP-AB12CD3", "/home/kpark9/y"], names=["Ana Ruiz"])
    run = Run(reg)

    def structural(value: str) -> str:
        return reg.redact(value, run.tm, run.scrubber, run.values, structural=True)

    assert structural("kpark9") == "{{USER_1}}"
    assert structural("KPARK9") == "{{USER_1}}"
    assert structural("Ana Ruiz") == "{{PERSON_1}}"
    assert structural("ana") == "{{PERSON_1}}"
    assert structural("desktop-ab12cd3") == "{{HOST_1}}"
    assert structural("mnunez") == "{{USER_2}}"
    for value in ("assistant", "tool_use", "kpark9 x", "", "{{USER_1}}"):
        assert structural(value) == value
    assert reg.audit("KPARK9", structural=True) == 1
    assert reg.audit("text", structural=True) == 0
    assert reg.audit("{{USER_1}}", structural=True) == 0


def test_structural_value_linked_account_is_user() -> None:
    reg = build(["/home/mnunez/x"], names=["Marta Núñez"])
    run = Run(reg)
    assert reg.redact("mnunez", run.tm, run.scrubber, run.values, structural=True) == ("{{USER_1}}")


# --- fix round 2 regressions -------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Hi\\nMarta here", "Hi\\n{{PERSON_1}} here"),
        ("line\\nN\\u00fa\\u00f1ez", "line\\n{{PERSON_1}}"),
        ("\\u201cMarta\\u201d said", "\\u201c{{PERSON_1}}\\u201d said"),
        ("q=Hi%20Marta%20N%C3%BA%C3%B1ez", "q=Hi%20{{PERSON_1}}"),
        ("a\\tMarta", "a\\t{{PERSON_1}}"),
        ("x\\bMarta\\fNúñez\\rMarta", "x\\b{{PERSON_1}}\\f{{PERSON_1}}\\r{{PERSON_1}}"),
        ("Marta\\u201d and Marta%2C", "{{PERSON_1}}\\u201d and {{PERSON_1}}%2C"),
        ("xMarta and Marta2 and \\Marta", "xMarta and Marta2 and \\{{PERSON_1}}"),
    ],
)
def test_names_after_escape_sequences(text: str, expected: str) -> None:
    reg = build([], names=["Marta Núñez"])
    run = Run(reg)
    assert run(text) == expected
    assert reg.audit(expected) == 0
    assert reg.audit(text) >= 1 if "PERSON" in expected else True


def test_accounts_and_hosts_after_escape_sequences() -> None:
    reg = build(["/home/mnunez/x", "on DESKTOP-AB12CD3"], zone="machine")
    run = Run(reg)
    out = run("a\\nmnunez and %20mnunez and a\\nDESKTOP-AB12CD3")
    assert out == "a\\n{{USER_1}} and %20{{USER_1}} and a\\n{{HOST_1}}"
    assert reg.audit("a\\nmnunez", scrubber=Scrubber(detectors=[])) == 1


@pytest.mark.parametrize(
    "line", ["PS C:\\Users\\Qz Leeman> dir", 'cd "C:\\Users\\Qz Leeman"', "C:\\Users\\Qz Leeman"]
)
def test_profile_with_space_and_terminator(line: str) -> None:
    reg = build([line], zone="machine")
    assert [a.value for a in reg.accounts] == ["Qz Leeman"]
    assert "Leeman" not in Run(reg)(line)


def test_profile_with_space_extends_to_known_account() -> None:
    texts = [
        "C:\\Users\\Qz Leeman\\x",
        "PS C:\\Users\\Qz Leeman> dir",
        "C:\\Users\\Qz Leeman is here",
        "C:\\Users\\Qz Leeman now, ok",
    ]
    reg = build(texts, zone="machine")
    assert [a.value for a in reg.accounts] == ["Qz Leeman"]
    run = Run(reg)
    assert run("C:\\Users\\Qz Leeman is here") == "C:\\Users\\{{USER_1}} is here"
    assert run("C:\\Users\\Qz Leeman now, ok") == "C:\\Users\\{{USER_1}} now, ok"
    assert [a.value for a in build(["C:\\Users\\bob is here"], zone="machine").accounts] == ["bob"]


def test_all_common_multi_word_name_is_capitalized_only() -> None:
    reg = build([], names=["Will Park"])
    run = Run(reg)
    assert run("I will park near") == "I will park near"
    assert run("Will Park said, WILL PARK, WillPark, Will_Park") == (
        "{{PERSON_1}} said, {{PERSON_1}}, {{PERSON_1}}, {{PERSON_1}}"
    )
    assert run("will_park") == "will_park"
    run2 = Run(build(["my name is Mark White"]))
    assert run2("mark white paper") == "mark white paper"
    assert run2("Mark White said") == "{{PERSON_1}} said"


def test_structural_honours_case_rules() -> None:
    reg = build([], names=["Grace Núñez", "Jo Gil"])
    run = Run(reg)

    def structural(value: str) -> str:
        return reg.redact(value, run.tm, run.scrubber, run.values, structural=True)

    for value in ("grace", "GRACE", "Grace", "jo", "JOE"):
        assert structural(value) == value
    assert structural("Jo") == "{{PERSON_1}}"
    assert structural("núñez") == "{{PERSON_2}}"
    assert structural("grace núñez") == "{{PERSON_2}}"
    seeded = build([], names=["Grace"])
    assert seeded.audit("Grace", structural=True) == 0
    common_account = build(["/Users/mark/x", "projects/-Users-mark-dev/a"], zone="machine")
    assert [a.value for a in common_account.accounts] == ["mark"]
    assert common_account.audit("mark", structural=True) == 0


def _redact_time(reg: Registry, text: str) -> float:
    best = float("inf")
    for _ in range(3):
        run = Run(reg, Scrubber(detectors=[], stable_tokens=True))
        gc.collect()
        start = time.perf_counter()
        run(text)
        best = min(best, time.perf_counter() - start)
    return best


def _growth_ratio(measure: Callable[[str], float], unit: str, floor: float) -> float:
    n = 250
    small = measure(unit * n)
    while small < floor:
        n *= 2
        small = measure(unit * n)
    return measure(unit * (4 * n)) / small


def _scales_linearly(measure: Callable[[str], float], unit: str, floor: float = 0.05) -> bool:
    return any(_growth_ratio(measure, unit, floor) < 6 for _ in range(3))


def test_single_large_segment_scales_linearly() -> None:
    reg = build(["/home/mnunez/x"], names=["Marta Núñez"])
    assert _scales_linearly(lambda t: _redact_time(reg, t), "Marta mnunez x ", 0.02)


@pytest.mark.parametrize(
    "path",
    [
        "C--Users-m-qzlee-repo",
        "c--Users-mnunez-repo",
        "projects/-Users-mnunez-dev/a.jsonl",
        "projects/-home-mnunez/a.jsonl",
        "C--Users-mnunez-",
    ],
)
def test_encoded_only_account_is_not_registered(path: str) -> None:
    reg = build([path], zone="machine")
    assert reg.accounts == []
    assert reg.notes.count(ENCODED_ONLY_NOTE) == 1
    assert Run(reg)(path) == path
    assert reg.audit(path, scrubber=Scrubber(detectors=[])) == 0


def test_encoded_only_note_once_per_build() -> None:
    reg = build(["C--Users-m-qzlee-repo", "c--Users-mnunez-repo"], zone="machine")
    assert reg.notes.count(ENCODED_ONLY_NOTE) == 1


@pytest.mark.parametrize(
    "plain", [r"C:\Users\m.qzlee\x", "/home/m.qzlee/x", r"PS C:\Users\m.qzlee> dir"]
)
def test_encoded_path_redacts_after_plain_sighting(plain: str) -> None:
    for texts in ([plain, "C--Users-m-qzlee-repo"], ["C--Users-m-qzlee-repo", plain]):
        reg = build(texts, zone="machine")
        assert [a.value for a in reg.accounts] == ["m.qzlee"]
        assert ENCODED_ONLY_NOTE not in reg.notes
        assert Run(reg)("C--Users-m-qzlee-repo") == "C--Users-{{USER_1}}-repo"


def test_self_account_covers_encoded_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        capture, "read_self_identity", lambda: SelfIdentity(None, "mnunez", None, ())
    )
    reg = build(["c--Users-mnunez-repo"], zone="machine", self_identity=True)
    assert [a.value for a in reg.accounts] == ["mnunez"]
    assert ENCODED_ONLY_NOTE not in reg.notes
    assert Run(reg)("c--Users-mnunez-repo") == "c--Users-{{USER_1}}-repo"


# --- M3.8 registry hardening -------------------------------------------------------------

ESC = "\x1b"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("\\u001b[1mMarta\\u001b[0m", "\\u001b[1m{{PERSON_1}}\\u001b[0m"),
        (f"{ESC}[1mMarta Núñez{ESC}[0m", f"{ESC}[1m{{{{PERSON_1}}}}{ESC}[0m"),
        (f"{ESC}[1;32mMarta{ESC}[K", f"{ESC}[1;32m{{{{PERSON_1}}}}{ESC}[K"),
        ("'Hi\\xa0Marta'", "'Hi\\xa0{{PERSON_1}}'"),
        (
            "a\\vMarta \\aMarta \\eMarta \\0Marta",
            "a\\v{{PERSON_1}} \\a{{PERSON_1}} \\e{{PERSON_1}} \\0{{PERSON_1}}",
        ),
        ("%u00a0Marta", "%u00a0{{PERSON_1}}"),
        (f"Marta{ESC}[0m and Marta\\x", f"{{{{PERSON_1}}}}{ESC}[0m and {{{{PERSON_1}}}}\\x"),
        ("[5mMarta", "[5m{{PERSON_1}}"),
        ("xMarta and Marta2 and aMarta", "xMarta and Marta2 and aMarta"),
    ],
)
def test_names_after_ansi_and_hex_escapes(text: str, expected: str) -> None:
    reg = build([], names=["Marta Núñez"])
    assert Run(reg)(text) == expected
    if expected != text:
        assert reg.audit(text) >= 1
    assert reg.audit(expected) == 0


def test_accounts_and_hosts_after_ansi_escapes() -> None:
    reg = build(["/home/mnunez/x", "on DESKTOP-AB12CD3"], zone="machine")
    run = Run(reg)
    assert run("\\u001b[1mmnunez") == "\\u001b[1m{{USER_1}}"
    assert run(f"{ESC}[32mDESKTOP-AB12CD3{ESC}[0m") == f"{ESC}[32m{{{{HOST_1}}}}{ESC}[0m"
    assert run("\\x1bmnunez and %u0020mnunez") == "\\x1b{{USER_1}} and %u0020{{USER_1}}"
    plain = Scrubber(detectors=[])
    assert reg.audit("\\u001b[1mmnunez", scrubber=plain) == 1
    assert reg.audit(f"{ESC}[32mDESKTOP-AB12CD3", scrubber=plain) == 1


def test_core_surname_of_seeded_particle_name() -> None:
    reg = build([], names=["Ana De La Cruz"])
    assert reg.persons[0].aliases == ("Ana", "De La Cruz", "Cruz")
    run = Run(reg)
    assert run("Cruz said") == "{{PERSON_1}} said"
    assert run("Ana De La Cruz said") == "{{PERSON_1}} said"


def test_core_surname_of_intro_particle_name() -> None:
    run = Run(build(["my name is Ana Ruiz Del Valle"]))
    assert run("Valle said") == "{{PERSON_1}} said"
    assert run("Del Valle said, del valle") == "{{PERSON_1}} said, {{PERSON_1}}"


def test_particle_alias_with_common_core_is_case_sensitive() -> None:
    reg = build([], names=["Ana del Campo"])
    run = Run(reg)
    assert run("en el centro del campo") == "en el centro del campo"
    assert run("ask del Campo") == "ask {{PERSON_1}}"
    assert run("Campo said, campo") == "{{PERSON_1}} said, campo"


@pytest.mark.parametrize(
    "text", ["Soy Ingeniero De Software.", "Soy Fan De La Serie.", "Je suis Fan De La Musique."]
)
def test_title_cased_particle_phrase_redacts_nothing(text: str) -> None:
    reg = build([text])
    assert reg.persons == []
    prose = "trabajo de software y la serie de la musique"
    assert Run(reg)(prose) == prose


@pytest.mark.parametrize(("intro", "name"), [("Ali Can", "Ali Can"), ("Mia Will", "Mia Will")])
def test_common_first_word_keeps_second_starter(intro: str, name: str) -> None:
    reg = build([f"my name is {intro}"])
    assert person_names(reg) == [name]
    run = Run(reg)
    assert run(f"{name} said") == "{{PERSON_1}} said"
    low = name.lower() + " do it"
    assert run(low) == low


@pytest.mark.parametrize("label", ["Status", "Note", "Error"])
def test_label_word_after_intro_keeps_surname(label: str) -> None:
    reg = build([f"my name is Ana Ruiz {label}"])
    assert person_names(reg) == ["Ana Ruiz"]
    assert Run(reg)("Ruiz said") == "{{PERSON_1}} said"


@pytest.mark.parametrize(
    ("line", "account", "expected"),
    [
        ("C:\\Users\\Qz  Leeman\\x", "Qz  Leeman", "C:\\Users\\{{USER_1}}\\x"),
        ("C:\\Users\\Qz Leeman \\x", "Qz Leeman", "C:\\Users\\{{USER_1}} \\x"),
        ("PS C:\\Users\\Qz Leeman >", "Qz Leeman", "PS C:\\Users\\{{USER_1}} >"),
        ("C:\\Users\\Qz Leeman  ", "Qz Leeman", "C:\\Users\\{{USER_1}}  "),
        ("C:\\Users\\Qz Leeman\t", "Qz Leeman", "C:\\Users\\{{USER_1}}\t"),
        (
            "C:\\Users\\Ana De La Cruz Lopez\\x",
            "Ana De La Cruz Lopez",
            "C:\\Users\\{{USER_1}}\\x",
        ),
        ("C:\\Users\\Qz Leeman is here", "Qz Leeman", "C:\\Users\\{{USER_1}} is here"),
        ("C:\\Users\\ana de la cruz", "ana", "C:\\Users\\{{USER_1}} de la cruz"),
        (
            "Directory: C:\\Users\\Qz Leeman\n  Mode",
            "Qz Leeman",
            "Directory: C:\\Users\\{{USER_1}}\n  Mode",
        ),
        ("C:\\Users\\bob is here", "bob", "C:\\Users\\{{USER_1}} is here"),
        ("C:\\Users\\bob now, ok", "bob", "C:\\Users\\{{USER_1}} now, ok"),
    ],
)
def test_odd_profile_names(line: str, account: str, expected: str) -> None:
    reg = build([line], zone="machine")
    assert [a.value for a in reg.accounts] == [account]
    assert Run(reg)(line) == expected
    assert reg.audit(expected, scrubber=Scrubber(detectors=[])) == 0


@pytest.mark.parametrize(
    "texts",
    [
        ["C:\\Users\\Qz Leeman\\x", "C:\\Users\\Qz Leeman Ok"],
        ["C:\\Users\\Qz Leeman Ok", "C:\\Users\\Qz Leeman\\x"],
        ["C:\\Users\\Qz Leeman\\x", "C:\\Users\\Qz Leeman now, ok"],
        ["C:\\Users\\Qz  Leeman\\x", "C:\\Users\\Qz Leeman now, ok"],
    ],
)
def test_never_register_proper_prefix_of_profile(texts: list[str]) -> None:
    reg = build(texts, zone="machine")
    assert len(reg.accounts) == 1
    assert reg.accounts[0].value.split() == ["Qz", "Leeman"]


@pytest.mark.parametrize(
    "unit",
    [
        f"{ESC}[1mMarta{ESC}[0m mnunez ",
        "\\u001b[32mmnunez\\x0aMarta ",
        "Ana De La Cruz x ",
        "ssh -p 22 mnunez@workbox ok\n",
        "C:\\Users\\Marta Núñez Desktop\n",
        "\\033]0;mnunez@workbox\\007Marta ",
    ],
)
def test_ansi_and_particle_redaction_scales_linearly(unit: str) -> None:
    reg = build(["/home/mnunez/x"], names=["Marta Núñez", "Ana De La Cruz"])
    assert _scales_linearly(lambda t: _redact_time(reg, t), unit)


# --- M3.8 review round 1 -----------------------------------------------------------------

_SEQUENCES = ["[?25h", "[?25l", "[?2004h", "[1E", "[3L", "[6n", "(B", "7", "[1P", "[2X", "[1M"]


@pytest.mark.parametrize("seq", _SEQUENCES)
@pytest.mark.parametrize("esc", ["\x1b", "\\u001b"], ids=["raw", "literal"])
def test_names_after_terminal_sequences(esc: str, seq: str) -> None:
    reg = build([], names=["Marta Núñez"])
    text = f"{esc}{seq}Marta"
    out = Run(reg)(text)
    assert out == f"{esc}{seq}{{{{PERSON_1}}}}"
    assert reg.audit(text) == 1
    assert reg.audit(out) == 0


@pytest.mark.parametrize("text", ["\\U0001F600Marta", "\\x1b7Marta", "\\e7Marta", "\\0337Marta"])
def test_names_after_long_and_short_escapes(text: str) -> None:
    reg = build([], names=["Marta Núñez"])
    assert Run(reg)(text) == text.replace("Marta", "{{PERSON_1}}")
    assert reg.audit(text) == 1


@pytest.mark.parametrize("esc", ["\x1b", "\\u001b"], ids=["raw", "literal"])
def test_bracketed_paste_prompt_registers_account(esc: str) -> None:
    line = f"{esc}[?2004hmnunez@workbox:~/repo$ ls"
    reg = build([line], zone="machine")
    assert [a.value for a in reg.accounts] == ["mnunez"]
    out = Run(reg)(line)
    assert out == f"{esc}[?2004h{{{{USER_1}}}}@{{{{HOST_1}}}}:~/repo$ ls"
    assert reg.audit(out, scrubber=Scrubber(detectors=[])) == 0


def test_salutation_does_not_register_contraction() -> None:
    reg = build(["Hi, I'm Ana Ruiz."])
    assert person_names(reg) == ["Ana Ruiz"]
    assert Run(reg)("I'm here, I'm Ana") == "I'm here, I'm {{PERSON_1}}"


def test_particle_alias_with_common_core_has_caps_and_title_forms() -> None:
    run = Run(build(["me llamo Ana del Campo"]))
    assert run("DEL CAMPO said, del Campo, Del Campo") == (
        "{{PERSON_1}} said, {{PERSON_1}}, {{PERSON_1}}"
    )
    assert run("centro del campo") == "centro del campo"


@pytest.mark.parametrize(
    ("intro", "prose"),
    [
        ("me llamo Marta Domingo Núñez", "el domingo y el Domingo"),
        ("my name is Jo English Gil", "in english and English"),
        ("me llamo Ana Abril Gil", "en abril y Abril"),
        ("my name is Bob French Lopez", "french fries and French"),
    ],
)
def test_calendar_and_nationality_surnames_get_no_alias(intro: str, prose: str) -> None:
    run = Run(build([intro]))
    assert run(prose) == prose
    full = intro.split(" is ")[-1].split(" llamo ")[-1]
    assert run(f"{full} said") == "{{PERSON_1}} said"


def test_seeded_month_surname_is_capitalized_only() -> None:
    run = Run(build([], names=["Ana March"]))
    assert run("March said, in march") == "{{PERSON_1}} said, in march"


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("`C:\\Users\\Qz Leeman`", "`C:\\Users\\{{USER_1}}`"),
        ("(C:\\Users\\Qz Leeman)", "(C:\\Users\\{{USER_1}})"),
        ("C:\\Users\\Qz Leeman:", "C:\\Users\\{{USER_1}}:"),
        ("[C:\\Users\\Qz Leeman]", "[C:\\Users\\{{USER_1}}]"),
        ("C:\\Users\\Qz Leeman, then", "C:\\Users\\{{USER_1}}, then"),
        ("C:\\Users\\Qz\u00a0Leeman\\x", "C:\\Users\\{{USER_1}}\\x"),
        ("C:\\Users\\Qz   Leeman\\x", "C:\\Users\\{{USER_1}}\\x"),
    ],
)
def test_profile_terminators_and_separators(line: str, expected: str) -> None:
    reg = build([line], zone="machine")
    assert [a.value.split() for a in reg.accounts] == [["Qz", "Leeman"]]
    assert Run(reg)(line) == expected


@pytest.mark.parametrize(
    ("line", "account"),
    [("C:\\Users\\jo park", "jo"), ("C:\\Users\\bob is here, ok", "bob")],
)
def test_lowercase_prose_after_profile_is_trimmed(line: str, account: str) -> None:
    assert [a.value for a in build([line], zone="machine").accounts] == [account]


def test_confirmed_profile_absorbs_soft_and_respaced_forms() -> None:
    texts = ["C:\\Users\\Qz Leeman, then", "C:\\Users\\Qz  Leeman\\x", "C:\\Users\\Qz Leeman\\y"]
    reg = build(texts, zone="machine")
    assert [a.value for a in reg.accounts] == ["Qz  Leeman"]
    assert Run(reg)("C:\\Users\\Qz Leeman\\y") == "C:\\Users\\{{USER_1}}\\y"


# --- M3.8 review round 2 -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("intro", "person", "said"),
    [
        ("I'm Ana Ruiz Thanks Bob", "Ana Ruiz", "Ruiz said"),
        ("Hi, I'm Ana Ruiz Can Bob join?", "Ana Ruiz", "Ruiz said"),
        ("Soy Ana Ruiz Gracias Bob", "Ana Ruiz", "Ruiz said"),
        ("my name is Ana Ruiz Thanks Bob", "Ana Ruiz", "Ruiz said"),
        ("my name is Ana Ruiz Hello Bob", "Ana Ruiz", "Ruiz said"),
        ("my name is Ana Ruiz Gracias Bob", "Ana Ruiz", "Ruiz said"),
        ("my name is Ana Ruiz Today Bob is out", "Ana Ruiz", "Ruiz said"),
        ("I am Ana Ruiz Monday.", "Ana Ruiz", "Ruiz said"),
        ("Hi, I'm Ana Ruiz Spanish teacher.", "Ana Ruiz", "Ruiz said"),
        ("Soy Ana Ruiz Lunes y Martes.", "Ana Ruiz", "Ruiz said"),
        ("I'm Marta Núñez January intern.", "Marta Núñez", "Núñez said"),
        ("my name is Ana Ruiz Monday", "Ana Ruiz", "Ruiz said"),
        ("my name is Ana Ruiz Spanish", "Ana Ruiz", "Ruiz said"),
        ("my name is Ana Ruiz Gil Monday", "Ana Ruiz Gil", "Gil said"),
    ],
)
def test_intro_keeps_real_surname_alias(intro: str, person: str, said: str) -> None:
    reg = build([intro])
    assert person_names(reg) == [person]
    run = Run(reg)
    assert run(said) == "{{PERSON_1}} said"
    assert run("Bob said") == "Bob said"


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("C:\\Users\\mnunez   1,024 bytes", "C:\\Users\\{{USER_1}}   1,024 bytes"),
        ("C:\\Users\\mnunez\u00a0\u00a0README.md", "C:\\Users\\{{USER_1}}\u00a0\u00a0README.md"),
        ("C:\\Users\\mnunez   x", "C:\\Users\\{{USER_1}}   x"),
        ("C:\\Users\\mnunez   Leeman", "C:\\Users\\{{USER_1}}   Leeman"),
    ],
)
def test_profile_with_unshaped_words_keeps_first_word(line: str, expected: str) -> None:
    reg = build([line], zone="machine")
    assert [a.value for a in reg.accounts] == ["mnunez"]
    run = Run(reg)
    assert run(line) == expected
    assert run("ask mnunez") == "ask {{USER_1}}"


@pytest.mark.parametrize(
    ("line", "account"),
    [
        ("C:\\Users\\mnunez   1\\x", "mnunez   1"),
        ("C:\\Users\\Qz Leeman\\x", "Qz Leeman"),
        ("C:\\Users\\Ana De La Cruz Lopez\\x", "Ana De La Cruz Lopez"),
        ("`C:\\Users\\Ana de la Cruz`", "Ana de la Cruz"),
    ],
)
def test_profile_shape_rule_keeps_terminated_and_name_shaped(line: str, account: str) -> None:
    assert [a.value for a in build([line], zone="machine").accounts] == [account]


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (
            "\x1b[01;32mmnunez@workbox\x1b[00m:\x1b[01;34m~/repo\x1b[00m$ ls",
            "\x1b[01;32m{{USER_1}}@{{HOST_1}}\x1b[00m:\x1b[01;34m~/repo\x1b[00m$ ls",
        ),
        (
            "\\u001b[01;32mmnunez@workbox\\u001b[00m:\\u001b[01;34m~/repo\\u001b[00m$ ls",
            "\\u001b[01;32m{{USER_1}}@{{HOST_1}}\\u001b[00m:\\u001b[01;34m~/repo\\u001b[00m$ ls",
        ),
        ("\x1b]0;mnunez@workbox: ~/repo\x07", "\x1b]0;{{USER_1}}@{{HOST_1}}: ~/repo\x07"),
        (
            "\\u001b]0;mnunez@workbox: ~/repo\\u0007",
            "\\u001b]0;{{USER_1}}@{{HOST_1}}: ~/repo\\u0007",
        ),
        ("\x1b]2;mnunez@workbox: ~/repo\x1b\\", "\x1b]2;{{USER_1}}@{{HOST_1}}: ~/repo\x1b\\"),
    ],
)
def test_coloured_and_title_prompts_redact(line: str, expected: str) -> None:
    reg = build([line], zone="machine")
    run = Run(reg)
    assert run(line) == expected
    assert run("ask mnunez on workbox") == "ask {{USER_1}} on {{HOST_1}}"
    assert reg.audit(expected, scrubber=Scrubber(detectors=[])) == 0


# --- M3.9 registry gaps ------------------------------------------------------------------


def test_strong_intro_run_on_keeps_surname_alias() -> None:
    reg = build(["my name is Ana Ruiz Can Bob join"])
    assert person_names(reg) == ["Ana Ruiz"]
    run = Run(reg)
    assert run("Ana Ruiz said, Ruiz agreed") == "{{PERSON_1}} said, {{PERSON_1}} agreed"
    assert run("Bob said") == "Bob said"


@pytest.mark.parametrize(
    ("intro", "full", "prose"),
    [
        ("my name is Julio Ruiz", "Julio Ruiz", "en julio y en Julio"),
        ("me llamo Domingo Gil", "Domingo Gil", "el domingo y el Domingo"),
        ("me llamo Germán Ruiz", "Germán Ruiz", "in german and German"),
    ],
)
def test_calendar_first_word_registers_without_single_alias(
    intro: str, full: str, prose: str
) -> None:
    reg = build([intro])
    assert person_names(reg) == [full]
    run = Run(reg)
    assert run(f"{full} said") == "{{PERSON_1}} said"
    assert run(f"{full.split()[-1]} said") == "{{PERSON_1}} said"
    assert run(prose) == prose
    assert run(intro).endswith("{{PERSON_1}}")


def test_weak_intro_with_calendar_middle_name_redacts() -> None:
    reg = build(["I'm Ana Abril Gil"])
    assert person_names(reg) == ["Ana Abril Gil"]
    run = Run(reg)
    assert run("I'm Ana Abril Gil") == "I'm {{PERSON_1}}"
    assert run("Gil said, en abril") == "{{PERSON_1}} said, en abril"


@pytest.mark.parametrize(
    "text", ["Hi Jo Park,", "Thanks, Jo Park", "Regards,\nJo Park", "Dr. Jo Park will join"]
)
def test_common_surname_from_weak_rule_is_capitalized_only(text: str) -> None:
    reg = build([text])
    assert person_names(reg) == ["Jo Park"]
    run = Run(reg)
    assert run("Jo Park and jo park") == "{{PERSON_1}} and {{PERSON_1}}"
    assert run("Park agreed in the park") == "{{PERSON_1}} agreed in the park"
    assert run("PARK and park") == "PARK and park"


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("$ ssh mnunez@workbox", "$ ssh {{USER_1}}@{{HOST_1}}"),
        ("ssh -p 22 mnunez@workbox", "ssh -p 22 {{USER_1}}@{{HOST_1}}"),
        ("scp file mnunez@workbox:/tmp", "scp file {{USER_1}}@{{HOST_1}}:/tmp"),
        ("  mnunez@workbox:~$ ls", "  {{USER_1}}@{{HOST_1}}:~$ ls"),
        (
            "\\033]0;mnunez@workbox: ~/repo\\007",
            "\\033]0;{{USER_1}}@{{HOST_1}}: ~/repo\\007",
        ),
        ("\x1b]1;mnunez@workbox\x07", "\x1b]1;{{USER_1}}@{{HOST_1}}\x07"),
        ("\x1b]0;mnunez@workbox\x07", "\x1b]0;{{USER_1}}@{{HOST_1}}\x07"),
    ],
)
def test_ssh_and_title_prompts_redact(line: str, expected: str) -> None:
    reg = build([line], zone="machine")
    assert [a.value for a in reg.accounts] == ["mnunez"]
    assert [h.value for h in reg.hosts] == ["workbox"]
    run = Run(reg)
    assert run(line) == expected
    assert run("ask mnunez on workbox") == "ask {{USER_1}} on {{HOST_1}}"
    assert reg.audit(expected, scrubber=Scrubber(detectors=[])) == 0


def test_short_ssh_account_redacted_in_context_only() -> None:
    line = "ssh jo@box"
    reg = build([line], zone="machine")
    run = Run(reg)
    assert run(line) == "ssh {{USER_1}}@{{HOST_1}}"
    assert run("jo and box") == "jo and box"


@pytest.mark.parametrize(
    "line",
    [
        "ssh git@github.com",
        "ssh -T git@gitlab.com",
        "ssh root@localhost",
        "ssh ubuntu@ubuntu",
        "scp f ec2-user@runner:/tmp",
        "\x1b]0;root@localhost: ~\x07",
    ],
)
def test_ssh_generic_accounts_and_hosts_excluded(line: str) -> None:
    reg = build([line], zone="machine")
    assert reg.accounts == []
    assert reg.hosts == []
    assert Run(reg, Scrubber(detectors=[]))(line) == line


def test_name_after_literal_octal_bel() -> None:
    reg = build([], names=["Marta Núñez"])
    assert Run(reg)("\\007Marta") == "\\007{{PERSON_1}}"


@pytest.mark.parametrize("text", ["Hi Team Lead,", "Thanks Mark Down", "Best,\nAcme Support"])
def test_common_word_salutations_register_nothing(text: str) -> None:
    reg = build([text])
    assert reg.persons == []
    assert Run(reg)(text) == text


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("C:\\Users\\Marta Núñez   <DIR>", "C:\\Users\\{{USER_1}}   <DIR>"),
        ("C:\\Users\\Marta Núñez 2 Dir(s)", "C:\\Users\\{{USER_1}} 2 Dir(s)"),
        (
            "error at C:\\Users\\Marta Núñez is my profile line 3",
            "error at C:\\Users\\{{USER_1}} is my profile line 3",
        ),
        ("C:\\Users\\Marta Núñez Desktop", "C:\\Users\\{{USER_1}} Desktop"),
    ],
)
def test_profile_before_listing_or_folder_redacts_whole_name(line: str, expected: str) -> None:
    reg = build([line], zone="machine")
    assert [a.value for a in reg.accounts] == ["Marta Núñez"]
    run = Run(reg)
    assert run(line) == expected
    assert run("later Marta Núñez logged in") == "later {{USER_1}} logged in"
    assert reg.audit(expected, scrubber=Scrubber(detectors=[])) == 0


def test_folder_cut_profile_yields_to_terminated_profile() -> None:
    texts = ["C:\\Users\\Marta Núñez Desktop", "C:\\Users\\Marta Núñez\\x"]
    reg = build(texts, zone="machine")
    assert [a.value for a in reg.accounts] == ["Marta Núñez"]


# --- M3.9 review round 1 -----------------------------------------------------------------


def test_copy_command_prose_keeps_address_owner() -> None:
    text = "If scp fails, email jdoe@example.com\nThen jdoe can help."
    reg = build([text])
    assert reg.accounts == []
    assert Run(reg, Scrubber(detectors=[]))(text) == text


@pytest.mark.parametrize(
    "text",
    [
        "scp is ok but bob@workbox: hi",
        "rsync is slow, ask bob@workbox later",
        "sftp access: mail jo@box now",
    ],
)
def test_copy_command_prose_registers_nothing(text: str) -> None:
    reg = build([text])
    assert (reg.accounts, reg.hosts, reg.persons) == ([], [], [])


def test_evaluative_words_get_no_alias() -> None:
    reg = build(["Thanks Bob Great!", "Thanks Ana Perfect."])
    assert reg.persons == []
    run = Run(reg)
    assert run("Great, that works. Great job") == "Great, that works. Great job"
    assert run("Perfect.") == "Perfect."


def test_curated_surname_alias_only_for_listed_words() -> None:
    run = Run(build(["Regards,\nBob Porter"]))
    assert run("Porter agreed, porter bag") == "{{PERSON_1}} agreed, porter bag"


@pytest.mark.parametrize("escape", ["\\007", "\\033", "\\177", "\\012"])
def test_names_after_three_digit_octal_escapes(escape: str) -> None:
    reg = build([], names=["Marta Núñez"])
    assert Run(reg)(f"{escape}Marta") == f"{escape}{{{{PERSON_1}}}}"


def test_profile_does_not_join_capitalized_prose() -> None:
    line = "C:\\Users\\Bob Then Alice ran it again today ok"
    reg = build([line], zone="machine")
    assert [a.value for a in reg.accounts] == ["Bob"]
    assert Run(reg)(line) == "C:\\Users\\{{USER_1}} Then Alice ran it again today ok"


# --- M3.9 review round 2 -----------------------------------------------------------------


def test_single_no_alias_surname_salutation_registers_nothing() -> None:
    reg = build(["Hi Field,", "Thanks Long!"])
    assert reg.persons == []


@pytest.mark.parametrize("text", ["Hi Fischer,", "Thanks Weber!", "Hallo Winter,"])
def test_single_uncommon_surname_salutation_still_registers(text: str) -> None:
    # Only common words on the no-alias list are refused as a one-word name.
    word = text.split()[1].strip(",!")
    out = Run(build([text]))(f"{word} said")
    assert out == "{{PERSON_1}} said"


def test_merged_person_keeps_uncommon_surname_alias() -> None:
    # "Rosa" sends the signature through the common-surname exception; "Fischer"
    # is not a common word, so the merged person keeps that alias.
    run = Run(build(["my name is Ana Rosa Fischer", "Regards,\nAna Rosa Fischer"]))
    assert run("Fischer said") == "{{PERSON_1}} said"


@pytest.mark.parametrize(
    ("text", "full", "prose"),
    [
        ("Regards,\nJo Read", "Jo Read", "Read the file. Read(file_path)"),
        ("Hi Jo Long,", "Jo Long", "Long story short, it works."),
        ("Bonjour Ana Petit,", "Ana Petit", "Petit à petit on avance."),
        ("Hi Ana Green,", "Ana Green", "Green means go."),
    ],
)
def test_no_alias_surname_redacts_full_name_only(text: str, full: str, prose: str) -> None:
    reg = build([text])
    assert person_names(reg) == [full]
    run = Run(reg)
    assert run(prose) == prose
    assert run(f"{full} said") == "{{PERSON_1}} said"


def test_alias_surname_keeps_capitalized_alias() -> None:
    run = Run(build(["Hi Jo Park,"]))
    assert run("Park agreed in the park") == "{{PERSON_1}} agreed in the park"


@pytest.mark.parametrize(
    ("text", "later"),
    [
        ("my name is Jo Fischer", "Fischer said, fischer ok"),
        ("Author: Jo Weber <jo.weber@example.com>", "Weber merged it"),
        ("my name is Jo Schneider", "Schneider agreed"),
        ("my name is Ana Koch", "Koch said no"),
    ],
)
def test_no_alias_surname_keeps_alias_outside_the_exception(text: str, later: str) -> None:
    # Only a person accepted through the common-surname exception loses the alias.
    out = Run(build([text]))(later)
    assert all(w not in out for w in ("Fischer", "fischer", "Weber", "Schneider", "Koch")), out


@pytest.mark.parametrize(
    ("text", "prose"),
    [
        ("Hi Ana Field,", "Field is required."),
        ("Hola Ana Campo,", "Campo obligatorio."),
        ("Hola Ana Rosa,", "Rosa es un color."),
    ],
)
def test_moved_surnames_leave_prose_alone(text: str, prose: str) -> None:
    run = Run(build([text]))
    assert run(prose) == prose


@pytest.mark.parametrize(
    ("text", "prose"),
    [
        ("Thanks Ana Bravo!", "Bravo! bravo"),
        ("Hallo Jo Winter,", "Der Winter kommt."),
        ("Hola Ana Cuesta,", "Cuesta mucho dinero."),
        ("Hallo Jo Pastor,", "Der Pastor sagt nein."),
        ("Hola Ana Fuente,", "Fuente: INE"),
    ],
)
def test_uncommon_surname_keeps_its_alias(text: str, prose: str) -> None:
    # A surname that is not a common word is found by the ordinary rules and keeps
    # the case-insensitive alias: over-redaction is preferred to a leaked surname.
    out = Run(build([text]))(prose)
    assert out != prose and "{{PERSON_1}}" in out


@pytest.mark.parametrize(
    "line",
    [
        "cd /tmp && scp f.txt mnunez@workbox:/tmp",
        "run `scp f.txt mnunez@workbox:/tmp` first",
        "C:\\repo>scp f.txt mnunez@workbox:/tmp",
    ],
)
def test_copy_command_forms_redact(line: str) -> None:
    reg = build([line], zone="machine")
    out = Run(reg, Scrubber(detectors=[]))(line)
    assert "mnunez" not in out
    assert "workbox" not in out
    assert "{{USER_1}}@{{HOST_1}}" in out


def test_copy_command_abbreviation_registers_nothing() -> None:
    reg = build(["scp e.g. bob@workbox now", "# scp vs. bob@workbox later"])
    assert (reg.accounts, reg.hosts) == ([], [])


# --- eval findings (docs/specs/eval-findings.md) ----------------------------------------------


def _red(text: str, **kwargs: Any) -> str:
    return TranscriptRedactor(**kwargs).redact_text(text, format="text").text


# D: an sftp or rsync target at a CRLF line end.


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("sftp mnunez@workbox\r\nok\r\n", "sftp {{USER_1}}@{{HOST_1}}\r\nok\r\n"),
        ("rsync -a src/ mnunez@workbox\r\nok\r\n", "rsync -a src/ {{USER_1}}@{{HOST_1}}\r\nok\r\n"),
    ],
)
def test_copy_target_at_a_crlf_line_end(text: str, expected: str) -> None:
    assert _red(text) == expected
    assert _red(text.replace("\r\n", "\n")) == expected.replace("\r\n", "\n")


# E: the first label of a dotted host.


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "The export on build-07.example.internal crashed.\nbuild-07 is down\n",
            "The export on {{HOST_1}} crashed.\n{{HOST_1}} is down\n",
        ),
        (
            "ssh deploy@build-07.example.internal 'journalctl'\n"
            "Nov 12 07:58:01 build-07 refund-worker[2211]: starting\n",
            "ssh {{EMAIL_1}} 'journalctl'\n"
            "Nov 12 07:58:01 {{HOST_1}} refund-worker[2211]: starting\n",
        ),
        (
            "mysql8.internal is up; mysql8 is the engine.\n",
            "{{HOST_1}} is up; {{HOST_1}} is the engine.\n",
        ),
    ],
)
def test_host_label_with_a_digit_and_a_letter_is_redacted(text: str, expected: str) -> None:
    assert _red(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "The printer.lan is down. Fix the printer.\n",
            "The {{HOST_1}} is down. Fix the printer.\n",
        ),
        (
            "db.example.internal and api.corp; the db and the api.\n",
            "{{HOST_1}} and {{HOST_2}}; the db and the api.\n",
        ),
        (
            "The export on docker-compose.local failed; docker-compose is down.\n",
            "The export on {{HOST_1}} failed; docker-compose is down.\n",
        ),
        ("The 2024.lan share; 2024 was a year.\n", "The {{HOST_1}} share; 2024 was a year.\n"),
        (
            "Nov 12 07:58:01 build-07 refund-worker[2211]: starting\n",
            "Nov 12 07:58:01 build-07 refund-worker[2211]: starting\n",
        ),
    ],
)
def test_host_label_without_a_digit_and_a_letter_as_on_dev(text: str, expected: str) -> None:
    assert _red(text) == expected


@pytest.mark.parametrize(
    ("host", "text", "expected"),
    [
        (
            "workbox.example.com",
            "ssh to workbox now; workbox.example.com is up\n",
            "ssh to {{HOST_1}} now; {{HOST_1}} is up\n",
        ),
        (
            "workbox.local",
            "ping workbox; workbox.local answers\n",
            "ping {{HOST_1}}; {{HOST_1}} answers\n",
        ),
    ],
)
def test_self_host_label_is_redacted(
    monkeypatch: pytest.MonkeyPatch, host: str, text: str, expected: str
) -> None:
    monkeypatch.setattr(capture, "read_self_identity", lambda: SelfIdentity(None, None, host, ()))
    assert _red(text, self_identity=True) == expected


# G: git remotes on public forges are no emails.


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "git remote add origin git@github.com:northwind-books/payments.git\n",
            "git remote add origin git@github.com:northwind-books/payments.git\n",
        ),
        (
            "git@github.com:mnunez/repo.git\n/home/mnunez/x\n",
            "git@github.com:{{USER_1}}/repo.git\n/home/{{USER_1}}/x\n",
        ),
        ("git@git.northwind-books.com:ana/repo.git\n", "{{EMAIL_1}}:ana/repo.git\n"),
    ],
)
def test_forge_remote_is_no_email(text: str, expected: str) -> None:
    assert _red(text) == expected
