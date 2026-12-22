"""Context keywords pick the label among candidates tied on the same span.

A keyword written shortly before a value, on the same line, decides which of the
tied detectors labels it. Context never changes what is redacted: spans and
validity stay the same, and with no keyword the label is the one the engine
picked before.
"""

from __future__ import annotations

import importlib.util
import itertools
import re
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from types import ModuleType

import pytest

from piigex import Scrubber
from piigex.core import _keyword_pattern
from piigex.detectors import _REGISTRY, get_detectors, get_registry, register
from piigex.detectors.base import Detector

ROOT = Path(__file__).resolve().parent.parent

NPI = "1234567893"  # us_npi and bg_pnf
RTN = "011000015"  # us_rtn and fr_siren
NHS = "9999010180"  # gb_nhs and bg_pnf
UTR = "9000000032"  # gb_utr and bg_pnf
PESEL = "96481834803"  # pl_pesel and hr_oib
BALTIC = "33309240064"  # ee_ik, hr_oib and lt_asmens
TCK = "57490335624"  # tr_tckimlik and pt_niss
NOT_NPI = "1234567894"  # be_vat only; us_npi rejects it
NONE_VALID = "1234567890"  # matched by several 10-digit patterns, valid for none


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


def _labels(s: Scrubber, text: str) -> list[str]:
    return [m.name for m in s.scan(text)]


def _label_at(s: Scrubber, text: str, value: str) -> str:
    start = text.rindex(value)
    found = [m for m in s.scan(text) if m.start == start]
    assert found, f"no match at {value!r} in {text!r}"
    return found[0].name


@pytest.fixture()
def no_context(monkeypatch: pytest.MonkeyPatch) -> Callable[[], None]:
    def patch() -> None:
        # A gated detector keeps its keywords: they decide whether it matches,
        # not only its label.
        for det in get_registry().values():
            if det.needs_context is None:
                monkeypatch.setattr(type(det), "context", ())

    return patch


# ---------------------------------------------------------------------------
# The ClassVar and its checks
# ---------------------------------------------------------------------------


def test_context_defaults_to_empty() -> None:
    assert Detector.context == ()
    assert get_registry()["intl_email"].context == ()


@pytest.mark.parametrize(
    "bad",
    [
        "",
        " ",
        " npi",
        "npi ",
        "NPI",
        "Npi",
        "x" * 41,
        "nhs  number",
        "nhs\tnumber",
        "nhs\nnumber",
        "nhs\u00a0number",
        "npi\t",
    ],
)
def test_invalid_keyword_raises(monkeypatch: pytest.MonkeyPatch, bad: str) -> None:
    monkeypatch.setattr(type(get_registry()["us_npi"]), "context", ("npi", bad))
    with pytest.raises(ValueError, match="us_npi"):
        Scrubber()


@pytest.mark.parametrize("bad", ["npi", ["npi"], {"npi"}])
def test_context_must_be_a_tuple(monkeypatch: pytest.MonkeyPatch, bad: object) -> None:
    monkeypatch.setattr(type(get_registry()["us_npi"]), "context", bad)
    with pytest.raises(ValueError, match="us_npi"):
        Scrubber()


# Abbreviations that are everyday words in English chat or in another covered
# language. They may appear inside a phrase ("btw nummer", "numer nip") but
# never as a keyword on their own.
CHAT_WORDS = {
    "btw",
    "nip",
    "cpr",
    "aba",
    "pnr",
    "eid",
    "cui",
    "dic",
    "naf",
    "kimlik",
    "matična",
    "maticna",
    "contribuinte",
    "kaartnummer",
    "identifikationsnummer",
}
# Single words kept although they are ordinary English words. "vat" is the
# standard English name of the tax and only ties inside the VAT family.
# "siren" and "routing" are how the French company number and the US routing
# number are written in practice; both only tie on 9-digit values. "swift" is
# how a BIC is labelled and opens only the all-letter BIC gate.
ALLOWED_SINGLE_WORDS = {"vat", "siren", "routing", "swift"}


def test_single_word_keywords_are_not_common_words() -> None:
    from piigex.transcript import lexicon

    singles = {kw for d in get_registry().values() for kw in d.context if " " not in kw}
    assert "npi" in singles
    flagged = sorted(
        kw
        for kw in singles - ALLOWED_SINGLE_WORDS
        if kw in CHAT_WORDS or lexicon.is_common_like(kw)
    )
    assert flagged == []
    assert lexicon.is_common_like("the") and lexicon.is_common_like("numero")


@pytest.mark.parametrize(
    ("prefer", "text", "label"),
    [
        (["us"], "Patient got CPR in the ambulance, ref 1003000126", "us_npi"),
        (["us"], "btw, here is the provider number 0100000070", "us_npi"),
        (None, "Can you nip over and check 8032056031", "bg_egn"),
        (["us"], "Use the ABA guidelines for 011000015", "us_rtn"),
        (None, "Kimlik bilgisi 57490335624", "pt_niss"),
    ],
)
def test_everyday_words_do_not_relabel(prefer: list[str] | None, text: str, label: str) -> None:
    assert _labels(Scrubber(prefer=prefer), text) == [label]


@pytest.mark.parametrize(
    ("text", "label"),
    [
        ("BTW-nummer 0100000070", "be_vat"),
        ("numer NIP 8032056031", "pl_nip"),
        ("NIP nr. 8032056031", "pl_nip"),
        ("CPR-nr. 1003000126", "dk_cpr"),
        ("ABA routing 011000015", "us_rtn"),
        ("Kimlik No: 57490335624", "tr_tckimlik"),
        ("r.č. 1212121218", "cz_rc"),
        ("RČ 1212121218", "cz_rc"),
    ],
)
def test_phrase_keywords_still_label(text: str, label: str) -> None:
    assert _labels(Scrubber(prefer=["us"]), text) == [label]


def test_forty_character_keyword_is_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    long_kw = "national provider identifier number list"
    assert len(long_kw) == 40
    monkeypatch.setattr(type(get_registry()["us_npi"]), "context", (long_kw,))
    assert _labels(Scrubber(), f"National Provider Identifier Number List {NPI}") == ["us_npi"]


def test_patched_context_shows_in_a_new_scrubber(monkeypatch: pytest.MonkeyPatch) -> None:
    text = f"provider id {NPI}"
    assert _labels(Scrubber(), text) == ["bg_pnf"]
    monkeypatch.setattr(type(get_registry()["us_npi"]), "context", ("provider id",))
    assert _labels(Scrubber(), text) == ["us_npi"]
    monkeypatch.setattr(type(get_registry()["us_npi"]), "context", ())
    assert _labels(Scrubber(), f"NPI {NPI}") == ["bg_pnf"]


def test_value_group_detector_context_is_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    grouped = get_registry()["secrets_assignment"]
    assert grouped.value_group is not None
    text = 'password = "Tr0ub4dor&3-horse" and NPI 1234567893'
    before = Scrubber().scan(text)
    monkeypatch.setattr(type(grouped), "context", ("password", "NOT CHECKED"))
    assert Scrubber().scan(text) == before


# ---------------------------------------------------------------------------
# Labels from keywords
# ---------------------------------------------------------------------------


LABELLED = [
    (f"NPI: {NPI}", NPI, "us_npi", "bg_pnf"),
    (f"PNF {NPI}", NPI, "bg_pnf", "us_npi"),
    (f"ЛНЧ {NPI}", NPI, "bg_pnf", "us_npi"),
    (f"routing {RTN}", RTN, "us_rtn", "fr_siren"),
    (f"SIREN {RTN}", RTN, "fr_siren", "us_rtn"),
    (f"NHS number {NHS}", NHS, "gb_nhs", "bg_pnf"),
    (f"UTR {UTR}", UTR, "gb_utr", "bg_pnf"),
    (f"PESEL {PESEL}", PESEL, "pl_pesel", "hr_oib"),
    (f"isikukood {BALTIC}", BALTIC, "ee_ik", "lt_asmens"),
    (f"asmens kodas {BALTIC}", BALTIC, "lt_asmens", "ee_ik"),
    (f"OIB {BALTIC}", BALTIC, "hr_oib", "ee_ik"),
    (f"TC Kimlik {TCK}", TCK, "tr_tckimlik", "pt_niss"),
    (f"T.C. Kimlik No {TCK}", TCK, "tr_tckimlik", "pt_niss"),
]


@pytest.mark.parametrize(("text", "value", "label", "other"), LABELLED)
def test_keyword_picks_the_label(text: str, value: str, label: str, other: str) -> None:
    # Whichever of the two the plain tie-break would choose, the keyword wins.
    for prefer in (None, [other]):
        s = Scrubber(prefer=prefer)
        assert _label_at(s, text, value) == label
        assert s.clean(text).endswith("{{" + get_registry()[label].token + "}}")


@pytest.mark.parametrize(("text", "value", "label", "other"), LABELLED)
def test_label_without_keyword_is_unchanged(
    text: str, value: str, label: str, other: str, no_context: Callable[[], None]
) -> None:
    prefers = (None, [label], [other])
    with_context = [Scrubber(prefer=p) for p in prefers]
    no_context()
    for prefer, s in zip(prefers, with_context, strict=True):
        plain = Scrubber(prefer=prefer)
        for t in (value, f"see the file {value}", f"{value} later {text}"):
            assert s.scan(t)[0] == plain.scan(t)[0]


def _accepts(det: Detector, sample: str) -> bool:
    if det.pattern.fullmatch(sample) is None:
        return False
    try:
        return bool(det.validate(sample))
    except Exception:
        return True


def test_every_collision_follows_its_keyword() -> None:
    # For every VALID_* sample that more than one default detector accepts, a
    # keyword of one of them that no other accepting detector also finds gives
    # that detector's label. Where the keyword is shared, the label is one of
    # the detectors it names.
    collisions = _script("collisions")
    s = Scrubber()
    dets = [d for d in get_detectors() if d.value_group is None]
    shared_only: set[str] = set()
    checked = 0
    for sample in sorted(collisions.samples()):
        accepting = [d for d in dets if _accepts(d, sample)]
        if len(accepting) < 2:
            continue
        for det in accepting:
            unique = False
            for kw in det.context:
                text = f"{kw.upper()} {sample}"
                start = len(kw) + 1
                named = {
                    o.name
                    for o in accepting
                    if o.context
                    and any(
                        m.end() <= start
                        for m in _keyword_pattern(o.context).finditer(text, 0, start + 1)
                    )
                }
                label = _label_at(s, text, sample)
                if named == {det.name}:
                    unique = True
                    assert label == det.name, f"{text!r} labelled {label}"
                else:
                    assert label in named, f"{text!r} labelled {label}"
                checked += 1
            if not unique:
                shared_only.add(det.name)
    assert checked > 100
    # Czech and Slovak birth numbers share their name, so registry order picks.
    # The generic EU VAT label shares "vat" with the national VAT detectors,
    # which keep their own label.
    assert shared_only <= {"cz_rc", "sk_rc", "intl_eu_vat"}


def test_backlog_pairs_follow_their_keyword() -> None:
    s = Scrubber()
    assert _labels(s, f"NHS {NHS}") == ["gb_nhs"]
    assert _labels(s, f"UTR: {UTR}") == ["gb_utr"]
    assert _labels(s, f"NPI {NPI}") == ["us_npi"]
    assert _labels(s, f"routing number {RTN}") == ["us_rtn"]
    assert _labels(Scrubber(regions=["us", "fr"], prefer=["us"]), f"SIREN {RTN}") == ["fr_siren"]


# ---------------------------------------------------------------------------
# The collisions report
# ---------------------------------------------------------------------------


def test_every_colliding_detector_has_context() -> None:
    collisions = _script("collisions")
    pairs = collisions.collisions()
    assert ("bg_pnf", "us_npi") in pairs
    assert collisions.uncovered(pairs) == []


def test_collision_check_fails_without_context(monkeypatch: pytest.MonkeyPatch) -> None:
    collisions = _script("collisions")
    pairs = collisions.collisions()
    monkeypatch.setattr(type(get_registry()["us_npi"]), "context", ())
    assert collisions.uncovered(pairs) == ["us_npi"]


def test_collisions_doc_is_current() -> None:
    collisions = _script("collisions")
    doc = (ROOT / "docs" / "collisions.md").read_text(encoding="utf-8")
    assert doc == collisions.render(collisions.collisions())


# ---------------------------------------------------------------------------
# Window and bounds
# ---------------------------------------------------------------------------


def test_nearest_keyword_wins() -> None:
    text = f"NPI {NPI}, PNF {NPI}"
    assert _labels(Scrubber(), text) == ["us_npi", "bg_pnf"]
    assert _labels(Scrubber(prefer=["us"]), text) == ["us_npi", "bg_pnf"]


def test_nearest_hit_of_one_detector_counts() -> None:
    # us_npi has an older hit too; only its nearest one is measured.
    text = f"NPI and PNF and NPI {NPI}"
    assert _labels(Scrubber(), text) == ["us_npi"]


@pytest.mark.parametrize("sep", ["\n", "\r", "\r\n"])
def test_window_stops_at_line_break(sep: str) -> None:
    assert _labels(Scrubber(), f"NPI{sep}{NPI}") == ["bg_pnf"]
    assert _labels(Scrubber(), f"PNF{sep}NPI {NPI}") == ["us_npi"]


def test_window_is_48_characters() -> None:
    near = "NPI" + " " * 45 + NPI  # keyword starts 48 before the value
    far = "NPI" + " " * 46 + NPI
    assert _labels(Scrubber(), near) == ["us_npi"]
    assert _labels(Scrubber(), far) == ["bg_pnf"]


@pytest.mark.parametrize("text", [f"SPNF {NPI}", f"PNFS {NPI}", f"pnfx{NPI}", f"2PNF {NPI}"])
def test_bounds_reject_pnf(text: str) -> None:
    assert _labels(Scrubber(prefer=["us"]), text) == ["us_npi"]


@pytest.mark.parametrize("text", [f"snpi {NPI}", f"npis {NPI}", f"NPIX{NPI}", f"9NPI {NPI}"])
def test_bounds_reject_npi(text: str) -> None:
    assert _label_at(Scrubber(), text, NPI) == "bg_pnf"


@pytest.mark.parametrize(
    "text", [f"PNF{NPI}", f"PNF#{NPI}", f"(PNF) {NPI}", f"é PNF {NPI}", f"bg_pnf {NPI}"]
)
def test_digit_or_punctuation_may_follow_keyword(text: str) -> None:
    assert _labels(Scrubber(prefer=["us"]), text) == ["bg_pnf"]


def test_left_bound_sees_text_before_window() -> None:
    # The window starts at N, but the S before it still blocks the hit.
    text = "SNPI" + " " * 45 + NPI
    assert text.index(NPI) - 48 == 1
    assert _labels(Scrubber(), text) == ["bg_pnf"]
    assert _labels(Scrubber(), " NPI" + " " * 45 + NPI) == ["us_npi"]


def test_keyword_after_value_is_not_used() -> None:
    assert _labels(Scrubber(), f"{NPI} (NPI)") == ["bg_pnf"]


def test_keyword_inside_another_match_counts() -> None:
    # The keyword is read from the text before redaction.
    s = Scrubber(detectors=["intl_email", "bg_pnf", "us_npi"])
    text = f"npi@example.com {NPI}"
    assert _labels(s, text) == ["intl_email", "us_npi"]


@pytest.mark.parametrize(
    "text",
    [
        f"TC-Kimlik {TCK}",
        f"tc_kimlik {TCK}",
        f"TC Kimlik No {TCK}",
        f"T.C. Kimlik No {TCK}",
        f"T.C. KİMLİK NO: {TCK}",
        f"TCKN {TCK}",
    ],
)
def test_phrase_separators(text: str) -> None:
    assert _label_at(Scrubber(), text, TCK) == "tr_tckimlik"


def test_longest_keyword_first() -> None:
    pattern = _keyword_pattern(("nhs", "nhs number"))
    m = pattern.search("NHS number 9999010180")
    assert m is not None and m.group(0) == "NHS number"


def test_nfd_text_does_not_hit_composed_keyword() -> None:
    pattern = _keyword_pattern(("henkilötunnus",))
    assert pattern.search("Henkilötunnus 131052-308T")
    assert pattern.search("henkilo\u0308tunnus 131052-308T") is None


# ---------------------------------------------------------------------------
# Context never changes what is redacted
# ---------------------------------------------------------------------------


def test_keyword_never_rescues_an_invalid_match() -> None:
    assert _labels(Scrubber(), f"NPI {NOT_NPI}") == ["be_vat"]
    assert Scrubber().clean(f"NPI {NOT_NPI}") == "NPI {{BE_VAT}}"


def test_keyword_never_moves_a_match_to_another_span() -> None:
    # us_ssn takes nine digits and so never ties with a ten-digit value.
    assert _labels(Scrubber(), f"SSN {NPI}") == ["bg_pnf"]
    assert _labels(Scrubber(), f"SSN {RTN}") == ["fr_siren"]


def test_all_invalid_tie_follows_keyword() -> None:
    plain = Scrubber().scan(NONE_VALID)
    assert [m.valid for m in plain] == [False]
    found = Scrubber().scan(f"NPI {NONE_VALID}")
    assert [(m.name, m.valid) for m in found] == [("us_npi", False)]
    assert Scrubber().clean(f"NPI {NONE_VALID}") == f"NPI {NONE_VALID}"


def test_validate_false_tie_follows_keyword() -> None:
    s = Scrubber(validate=False)
    assert [(m.name, m.valid) for m in s.scan(f"NPI {NONE_VALID}")] == [("us_npi", False)]
    assert [(m.name, m.valid) for m in s.scan(f"NPI {NPI}")] == [("us_npi", True)]
    assert [(m.name, m.valid) for m in s.scan(f"PNF {NOT_NPI}")] == [("bg_pnf", False)]
    assert s.clean(f"NPI {NONE_VALID}") == "NPI {{US_NPI}}"


def test_context_beats_prefer_only_with_keyword() -> None:
    assert _labels(Scrubber(prefer=["us"]), NPI) == ["us_npi"]
    assert _labels(Scrubber(prefer=["bg"]), NPI) == ["bg_pnf"]
    assert _labels(Scrubber(prefer=["us"]), f"PNF {NPI}") == ["bg_pnf"]
    assert _labels(Scrubber(prefer=["bg"]), f"NPI {NPI}") == ["us_npi"]
    assert _labels(Scrubber(prefer=["us"]), f"PESEL {PESEL}") == ["pl_pesel"]


def test_equal_distance_falls_to_prefer(monkeypatch: pytest.MonkeyPatch) -> None:
    reg = get_registry()
    monkeypatch.setattr(type(reg["us_npi"]), "context", ("provider",))
    monkeypatch.setattr(type(reg["bg_pnf"]), "context", ("provider",))
    text = f"provider {NPI}"
    assert _labels(Scrubber(), text) == ["bg_pnf"]
    assert _labels(Scrubber(prefer=["us"]), text) == ["us_npi"]


def _texts_with_and_without_keywords() -> tuple[list[str], list[str]]:
    collisions = _script("collisions")
    samples = sorted(collisions.samples(("VALID_", "INVALID_")))
    keywords = sorted({kw for d in get_registry().values() for kw in d.context})
    bench = _script("bench")
    plain = [*samples, bench.build_corpus(0.2), bench.build_transcript(0.2)]
    keyed = []
    for i, sample in enumerate(samples):
        keyed.append(f"{keywords[i % len(keywords)]} {sample}")
        keyed.append(f"{keywords[(i * 7 + 3) % len(keywords)].upper()}: {sample}.")
    rotate = itertools.cycle(keywords)
    for corpus in plain[-2:]:
        keyed.append(re.sub(r"(?<= )(?=\d)", lambda _m: next(rotate) + " ", corpus))
    return plain, keyed


def test_spans_never_change(no_context: Callable[[], None]) -> None:
    plain_texts, keyed_texts = _texts_with_and_without_keywords()
    texts = plain_texts + keyed_texts
    any_keyword = _keyword_pattern(
        tuple(sorted({kw for d in get_registry().values() for kw in d.context}))
    )
    with_context = Scrubber()
    with_context_nv = Scrubber(validate=False)
    no_context()
    plain = Scrubber()
    plain_nv = Scrubber(validate=False)
    changed = 0
    for text in texts:
        a, b = with_context.scan(text), plain.scan(text)
        assert [(m.start, m.end, m.valid) for m in a] == [(m.start, m.end, m.valid) for m in b]
        anv, bnv = with_context_nv.scan(text), plain_nv.scan(text)
        assert [(m.start, m.end) for m in anv] == [(m.start, m.end) for m in bnv]
        if any_keyword.search(text) is None:
            assert a == b
            assert anv == bnv
        changed += sum(x.name != y.name for x, y in zip(a, b, strict=True))
    # The keyed texts did exercise the context step.
    assert changed > 10


def test_context_restored_after_patch_builds_context_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    before = Scrubber()
    monkeypatch.setattr(type(get_registry()["us_npi"]), "context", ())
    assert _labels(Scrubber(), f"NPI {NPI}") == ["bg_pnf"]
    monkeypatch.undo()
    assert _labels(Scrubber(), f"NPI {NPI}") == ["us_npi"]
    assert _labels(before, f"NPI {NPI}") == ["us_npi"]


# ---------------------------------------------------------------------------
# Cost
# ---------------------------------------------------------------------------


def _cpu(fn: Callable[[str], object], text: str) -> float:
    # thread_time ticks in 15.6 ms steps on Windows, so each sample runs for
    # at least 0.1 s.
    calls = 0
    t0 = time.thread_time()
    while True:
        fn(text)
        calls += 1
        elapsed = time.thread_time() - t0
        if elapsed >= 0.1:
            return elapsed / calls


def test_cost_stays_linear_without_keywords(no_context: Callable[[], None]) -> None:
    filler = (
        "the account was opened by Ana on Monday and closed later with no reason given, see notes "
    )
    units = [f"{filler}{NPI if i % 2 else NHS} ; " for i in range(10_000)]
    text = "".join(units)
    assert len(text) >= 1_000_000
    keywords = tuple(sorted({kw for d in get_registry().values() for kw in d.context}))
    assert _keyword_pattern(keywords).search(text) is None
    with_context = Scrubber()
    no_context()
    plain = Scrubber()
    assert [(m.start, m.end) for m in with_context.scan(text)] == [
        (m.start, m.end) for m in plain.scan(text)
    ]
    best_ctx = best_plain = float("inf")
    for _ in range(7):
        best_ctx = min(best_ctx, _cpu(with_context.scan, text))
        best_plain = min(best_plain, _cpu(plain.scan, text))
    assert best_ctx < 2 * best_plain, (best_ctx, best_plain)


class _Counted(Detector):
    region = "intl"
    feasibility = "high"
    default_enabled = False
    pattern = re.compile(r"(?<![0-9])[0-9]{6}(?![0-9])", re.ASCII)
    calls: list[str]
    accept: Callable[[str], bool]

    def validate(self, candidate: str) -> bool:
        self.calls.append(candidate)
        return self.accept(candidate)


def _counted(name: str, keywords: tuple[str, ...], accept: Callable[[str], bool]) -> _Counted:
    cls = type(
        f"_Counted_{name}",
        (_Counted,),
        {"name": f"_test_ctx_{name}", "token": name.upper(), "context": keywords},
    )
    det: _Counted = cls()
    det.calls = []
    det.accept = accept
    return det


@pytest.fixture()
def counted() -> Iterator[list[_Counted]]:
    dets = [
        _counted("alpha", ("alpha",), lambda c: True),
        _counted("bravo", ("bravo",), lambda c: c != "222222"),
        _counted("charlie", ("charlie", "delta echo"), lambda c: c.startswith("1")),
    ]
    for d in dets:
        register(d)
    try:
        yield dets
    finally:
        for d in dets:
            _REGISTRY.pop(d.name, None)


def _calls(dets: list[_Counted], s: Scrubber, text: str) -> int:
    for d in dets:
        d.calls.clear()
    s.scan(text)
    return sum(len(d.calls) for d in dets)


@pytest.mark.parametrize("validate", [True, False])
def test_validator_calls_unchanged_without_keyword(
    counted: list[_Counted], monkeypatch: pytest.MonkeyPatch, validate: bool
) -> None:
    names = [d.name for d in counted]
    text = "codes 123456 and 222222, then 333333 or 123456 again; alpha\n 444444"
    with_context = Scrubber(detectors=names, validate=validate)
    for d in counted:
        monkeypatch.setattr(type(d), "context", ())
    plain = Scrubber(detectors=names, validate=validate)
    assert _calls(counted, with_context, text) == _calls(counted, plain, text)
    assert with_context.scan(text) == plain.scan(text)


def test_validator_calls_with_keyword(counted: list[_Counted]) -> None:
    s = Scrubber(detectors=[d.name for d in counted])
    alpha, bravo, charlie = counted
    assert _calls(counted, s, "x 123456") == 1
    # A hit validates only the candidate it points to.
    assert _calls(counted, s, "charlie 123456") == 2
    assert charlie.calls == ["123456"] and bravo.calls == []
    assert _labels(s, "charlie 123456") == ["_test_ctx_charlie"]
    # An invalid candidate with a hit does not take the label.
    assert _labels(s, "charlie 234567") == ["_test_ctx_alpha"]
    assert _labels(s, "Delta-Echo: 123456") == ["_test_ctx_charlie"]
    # The memo keeps one call per (detector, value) in a scan.
    assert _calls(counted, s, "bravo 123456 bravo 123456") == 2
    assert _labels(Scrubber(detectors=[d.name for d in counted]), "bravo 222222") == [
        "_test_ctx_alpha"
    ]


def test_validate_false_validates_only_the_winner(counted: list[_Counted]) -> None:
    s = Scrubber(detectors=[d.name for d in counted], validate=False)
    alpha, bravo, charlie = counted
    assert _calls(counted, s, "bravo 222222") == 1
    assert bravo.calls == ["222222"]
    assert [(m.name, m.valid) for m in s.scan("bravo 222222")] == [("_test_ctx_bravo", False)]


@pytest.mark.parametrize(
    ("text", "detector"),
    [
        ("cislo DIC CZ25123891", "cz_dic"),
        ("DIČ CZ25123891", "cz_dic"),
        ("DIC CZ25123891", "intl_eu_vat"),
        ("cod fiscal RO185472890", "ro_cf"),
        ("CUI RO185472890", "intl_eu_vat"),
    ],
)
def test_keywords_end_before_the_value_prefix(text: str, detector: str) -> None:
    # A keyword that ends with the value's own country prefix ("dic cz", "cui ro")
    # would end after the match starts and never count, so none is used.
    found = Scrubber(prefer=["intl"]).scan(text)
    assert [m.name for m in found] == [detector]
