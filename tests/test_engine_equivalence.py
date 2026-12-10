"""The scan engine must return exactly what the frozen reference engine returns.

The corpus is deterministic: every string literal and module-level sample from
the test files (which hold each detector's valid and invalid samples), lookalike
mutations of them, transcript fixture slices, prose, separators, unicode and
long digit and letter runs, glued together at random.
"""

from __future__ import annotations

import ast
import importlib
import random
import re
import warnings
from collections.abc import Callable
from pathlib import Path

import pytest
from _engine_reference import ReferenceEngine
from test_engine_robust import _RaisingGrouped, _RaisingNormalize, _RaisingValidate

from piigex import Scrubber
from piigex._prefilter import stands_alone
from piigex.detectors import _REGISTRY, get_registry, register
from piigex.detectors.base import Detector
from piigex.presets import SECRET_DETECTORS

TESTS = Path(__file__).parent
SEPARATORS = [" ", " ", " ", "\n", "\t", ", ", "-", ".", "/", ":", "=", '"', "'", "(", ")"]
SEPARATORS += ["@", "+", "_", "\r\n", "\\n", "; ", " - ", "  ", "#", "|", " "]
# Accented letters, a non-ASCII digit, superscript, CJK, Kelvin sign, dotted I,
# long s, emoji, no-break space, fullwidth digit and a Spanish N with tilde, and the
# zero-width space, direction mark, narrow no-break space and soft hyphen that fold.
UNICODE = ["é", "Ñ", "ß", "٣", "²", "東", "K", "İ"]
UNICODE += ["ſ", "\U0001f600", " ", "１", "ñ"]
UNICODE += ["\u200b", "\u200e", "\u202f", "\u00ad", "\uff14\uff11"]
PROSE = ["the", "account", "was", "opened", "by", "Ana", "on", "Monday", "and", "closed"]
PROSE += ["later", "with", "no", "reason", "given"]
# Context keywords in any case, so values tied on a span sometimes follow one.
KEYWORDS = sorted({kw for d in get_registry().values() for kw in d.context})
KEYWORDS += [kw.upper() for kw in KEYWORDS]
_ENGINE_TESTS = ("test_engine_robust.py", "test_engine_perf.py", "test_prefilter.py")


def _strings(value: object, out: set[str], depth: int = 0) -> None:
    if isinstance(value, str):
        if 1 <= len(value) <= 300:
            out.add(value)
    elif isinstance(value, (list, tuple, set, frozenset)) and depth < 3:
        for v in value:
            _strings(v, out, depth + 1)
    elif isinstance(value, dict) and depth < 3:
        for k, v in value.items():
            _strings(k, out, depth + 1)
            _strings(v, out, depth + 1)


def _literals() -> list[str]:
    # String constants in the test sources, plus module-level sample lists that
    # the test files compute at import time (stdnum-generated valid values).
    out: set[str] = set()
    for path in sorted(TESTS.glob("test_*.py")):
        # The robustness tests hold values that make their validators raise,
        # which the reference engine does not survive. The engine's own tests
        # hold regex sources and timing text, not detector samples.
        if path.name in (Path(__file__).name, *_ENGINE_TESTS):
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant):
                _strings(node.value, out)
        module = importlib.import_module(path.stem)
        for name, value in sorted(vars(module).items()):
            if not name.startswith("__"):
                _strings(value, out)
    return sorted(out)


def _fixture_slices(rng: random.Random) -> list[str]:
    out: list[str] = []
    for path in sorted((TESTS / "fixtures").rglob("*")):
        if not path.is_file():
            continue
        data = path.read_text(encoding="utf-8", errors="replace")
        for _ in range(8):
            i = rng.randrange(max(1, len(data) - 200))
            out.append(data[i : i + rng.randint(20, 200)])
    return out


def _mutate(rng: random.Random, s: str) -> str:
    kind = rng.randrange(9)
    if kind == 0 and s:
        i = rng.randrange(len(s))
        return s[:i] + rng.choice("0123456789AZaz-. ") + s[i + 1 :]
    if kind == 1:
        return s.lower()
    if kind == 2:
        return s.upper()
    if kind == 3:
        return re.sub(r"[ .\-/]", "", s)
    if kind == 4 and len(s) > 3:
        i = rng.randrange(1, len(s) - 1)
        return s[:i] + rng.choice([" ", "-", ".", "/", "\u00a0", "\u200b", "\n"]) + s[i:]
    if kind == 5:
        return rng.choice("0123456789Ab") + s
    if kind == 6:
        return s + rng.choice("0123456789Ab")
    if kind == 7 and len(s) > 2:
        a = rng.randrange(len(s))
        b = rng.randrange(a, len(s) + 1)
        return s[a:b]
    return s + s


def _run(rng: random.Random) -> str:
    kind = rng.randrange(6)
    n = rng.randint(5, 60)
    if kind == 0:
        return "".join(rng.choices("0123456789", k=n))
    if kind == 1:
        return "".join(rng.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZ", k=n))
    if kind == 2:
        return "AB12 " * rng.randint(2, 12)
    if kind == 3:
        return "".join(rng.choices("0123456789abcdef:", k=n))
    if kind == 4:
        return "".join(rng.choices("0123456789 -", k=n))
    return "".join(rng.choices("abcdefghijklmnopqrstuvwxyz0123456789_-", k=n))


def _corpus() -> list[str]:
    rng = random.Random(20260518)
    lits = _literals()
    slices = _fixture_slices(rng)
    texts: list[str] = []
    for i in range(600):
        pieces: list[str] = []
        for _ in range(rng.randint(1, 10)):
            r = rng.random()
            if r < 0.45:
                piece = rng.choice(lits)
            elif r < 0.65:
                piece = _mutate(rng, rng.choice(lits))
            elif r < 0.72:
                piece = rng.choice(slices)
            elif r < 0.82:
                piece = " ".join(rng.choices(PROSE + KEYWORDS, k=rng.randint(1, 6)))
            elif r < 0.9:
                piece = rng.choice(UNICODE)
            else:
                piece = _run(rng)
            pieces.append(piece)
            pieces.append(rng.choice(SEPARATORS))
        text = "".join(pieces)
        if i % 7 == 0:
            text = rng.choice(UNICODE) + text
        texts.append(text)
    # Every literal at least once, in shuffled groups of eight. Spaces keep each literal
    # whole, so a separator such as "-" never glues it to its neighbour.
    order = lits[:]
    rng.shuffle(order)
    for i in range(0, len(order), 8):
        texts.append("".join(" " + v + " " + rng.choice(SEPARATORS) for v in order[i : i + 8]))
    # And once on its own line: a random neighbour can glue onto a sample (a "-" or
    # "_" next to an API key) and hide the only valid value of a detector whenever a
    # new test literal or fixture shifts the shuffle.
    texts.append("\n".join(lits))
    texts += ["", " ", "\n", "AB12 " * 40, "1" * 200, "A" * 200, "\u00e9" * 20]
    return texts


CORPUS = _corpus()
ALL = list(get_registry())

CONFIGS: dict[str, Callable[[], Scrubber]] = {
    "default": lambda: Scrubber(),
    "all": lambda: Scrubber(detectors=ALL),
    "regions_us": lambda: Scrubber(regions=["us"]),
    "prefer_us": lambda: Scrubber(prefer=["us"]),
    "validate_false": lambda: Scrubber(validate=False),
    "secrets": lambda: Scrubber(detectors=list(SECRET_DETECTORS)),
    "all_validate_false": lambda: Scrubber(detectors=ALL, validate=False),
    "all_prefer": lambda: Scrubber(detectors=ALL, prefer=["secrets", "us", "gb"]),
    "stable": lambda: Scrubber(stable_tokens=True),
    "all_stable": lambda: Scrubber(detectors=ALL, stable_tokens=True),
}
# clean() and the JSON paths run on top of scan(); a prefix of the corpus is
# enough to show that they agree too.
CLEAN_TEXTS = 200
JSON_TEXTS = 60


class _Earliest:
    # Finds the earliest position where any one detector pattern matches, each
    # compiled on its own, as the combined regex would if joining patterns could
    # not change their meaning. It tries match() at each position, because
    # search() can skip a match when a pattern opens with a scoped type flag:
    # re.compile(r"(?u:\w)\d", re.ASCII).search("\u00e91") is None although
    # match() succeeds (CPython builds the search prefix with the outer flags).
    def __init__(self, dets: list[Detector]) -> None:
        self._rxs: list[re.Pattern[str]] = []
        for d in dets:
            try:
                self._rxs.append(re.compile(d.pattern.pattern, re.ASCII))
            except re.error:
                self._rxs.append(d.pattern)

    def search(self, text: str, pos: int) -> re.Match[str] | None:
        for p in range(pos, len(text) + 1):
            for rx in self._rxs:
                m = rx.match(text, p)
                if m is not None:
                    return m
        return None


class _OracleEngine(ReferenceEngine):
    # The reference engine with its single combined regex replaced by _Earliest.
    # The reference joins patterns with "|", which renumbers numeric group
    # references and cannot hold a global inline flag such as (?i) on Python
    # 3.11+; for detectors like that this is the behaviour it stands for.
    def __init__(self, scrubber: Scrubber) -> None:
        self._validate = scrubber._validate
        self._prefer_rank = scrubber._prefer_rank
        self._main = scrubber._main
        self._grouped = scrubber._grouped
        self._init_context()
        self._pattern = _Earliest(self._main)  # type: ignore[assignment]


def _json_doc(texts: list[str]) -> dict[str, object]:
    doc: dict[str, object] = {f"k{i}": t for i, t in enumerate(texts)}
    doc["rows"] = [{"password": t, "note": [t, i]} for i, t in enumerate(texts[:20])]
    return doc


def _check(make: Callable[[], Scrubber], texts: list[str], *, oracle: bool = False) -> None:
    s = make()
    twin = make()
    engine = _OracleEngine(twin) if oracle else ReferenceEngine(twin)
    twin.scan = engine.scan  # type: ignore[method-assign]
    twin._scan = engine.scan_marked  # type: ignore[method-assign]
    for text in texts:
        assert s.scan(text) == twin.scan(text), f"scan differs on {text!r}"
    for text in texts[:CLEAN_TEXTS]:
        assert s.clean(text) == twin.clean(text), f"clean differs on {text!r}"
    doc = _json_doc(texts[:JSON_TEXTS])
    assert s.scan_json(doc) == twin.scan_json(doc)
    assert s.clean_json(doc) == twin.clean_json(doc)


@pytest.mark.parametrize("config", list(CONFIGS))
def test_scan_matches_reference(config: str) -> None:
    _check(CONFIGS[config], CORPUS)


def _has_valid_sample(det: Detector) -> bool:
    for text in CORPUS:
        for m in det.pattern.finditer(text):
            value = m.group(det.value_group) if det.value_group else m.group(0)
            if value and det.validate(value):
                return True
    return False


def test_corpus_holds_a_valid_value_for_every_detector() -> None:
    missing = [name for name, det in get_registry().items() if not _has_valid_sample(det)]
    assert not missing


def _custom(name: str, pattern: re.Pattern[str], check: Callable[[str], bool]) -> Detector:
    cls = type(
        f"_Custom_{name}",
        (Detector,),
        {
            "name": f"_test_{name}",
            "token": name.upper(),
            "region": "intl",
            "feasibility": "high",
            "default_enabled": False,
            "pattern": pattern,
            "validate": lambda self, candidate: check(candidate),
        },
    )
    det: Detector = cls()
    return det


def _always(candidate: str) -> bool:
    return True


def _even(candidate: str) -> bool:
    return len(candidate) % 2 == 0


CUSTOM: dict[str, Callable[[], Detector]] = {
    # A group reference cannot sit inside the engine's lookbehind wrapper.
    "backref_named": lambda: _custom(
        "backref_named",
        re.compile(r"(?<![A-Za-z])(?P<_test_backref_q>['\"])[A-Z]{3}(?P=_test_backref_q)"),
        _always,
    ),
    # Can match the empty string, so no first character can be derived for it.
    "nullable": lambda: _custom("nullable", re.compile(r"(?<=\$)\d*"), bool),
    # A scoped Unicode group inside an ASCII pattern: \d also takes Arabic digits.
    "scoped_unicode": lambda: _custom(
        "scoped_unicode", re.compile(r"(?<![0-9])(?u:\d{4})(?![0-9])", re.ASCII), _always
    ),
    "scoped_unicode_word": lambda: _custom("scoped_unicode_word", re.compile(r"(?u:\w)\d"), _even),
    "scoped_ascii": lambda: _custom("scoped_ascii", re.compile(r"(?a:\w)\d\d\d\d\d"), _always),
    # Unicode semantics throughout, on text with non-ASCII letters and digits.
    "unicode_word": lambda: _custom(
        "unicode_word", re.compile(r"(?<![^\W\d_])[^\W\d_]{2,}\d"), _always
    ),
    # Numeric group references, which joining patterns would renumber.
    "ref_prefix": lambda: _custom("ref_prefix", re.compile(r"(\d)\d\d", re.ASCII), _always),
    "ref_repeat": lambda: _custom("ref_repeat", re.compile(r"(\d)\1\1\1", re.ASCII), _always),
    "conditional": lambda: _custom(
        "conditional", re.compile(r"(<)?[A-Z]{3}\d(?(1)>)", re.ASCII), _always
    ),
    # A global inline flag, the only kind the engine accepts: joined with other
    # patterns it would apply to all of them. Next to it, a pattern of the same
    # start that must keep Unicode semantics.
    "global_ascii": lambda: _custom("global_ascii", re.compile(r"(?a)zq\d\w?"), _always),
    "unicode_next": lambda: _custom("unicode_next", re.compile(r"zq\d\w\w"), _always),
}
CUSTOM_TEXTS = [
    'say "ABC" to $12 and $',
    "x'QQQ'y $ a@b.co",
    "$$1 'ABC\" GB29NWBK60161331926819",
    "pin \u0661\u0662\u0663\u0664 ok, pin 1234, pin 12345, \u0663\u0663\u0663\u0663\u0663",
    "\u00e91 \u00f12 \u0663\u0663 x1 \u6771\u4eac9 caf\u00e95 \u00d1and\u00fa77",
    "code 7777 and 123 and 1111 1112 22223 \u0662\u0662\u0662\u0662",
    "<ABC1> ABC2 <ABD3 ABE4> <<XYZ9>>",
    "zq12 zq1\u00e9\u00e9 zq1\u00e9 zq1 zq123 zq1x\u00f1 zq\u0661",
    "a12345 _99999 \u00e912345 ana@example.com 123-45-6789",
]


@pytest.mark.parametrize("names", [[n] for n in CUSTOM] + [list(CUSTOM)])
@pytest.mark.parametrize("kwargs", [{}, {"stable_tokens": True}, {"validate": False}])
def test_custom_detectors_match_reference(names: list[str], kwargs: dict[str, bool]) -> None:
    dets = [CUSTOM[n]() for n in names]
    for d in dets:
        register(d)
    try:
        detectors = [*(d.name for d in dets), "intl_email", "intl_iban", "us_ssn"]
        texts = CUSTOM_TEXTS + CORPUS[:150]
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            _check(lambda: Scrubber(detectors=detectors, **kwargs), texts, oracle=True)
        # Patterns that stand alone are the ones the reference engine gets wrong
        # (renumbered group references) or cannot build (global flags).
        if not any(stands_alone(d.pattern.pattern, int(d.pattern.flags)) for d in dets):
            _check(lambda: Scrubber(detectors=detectors, **kwargs), texts)
    finally:
        for d in dets:
            _REGISTRY.pop(d.name, None)


def test_global_unicode_flag_builds_and_matches() -> None:
    # A global (?u) cannot be compiled with the lanes' ASCII flag; the pattern
    # then gets a lane with its own flags instead of crashing Scrubber().
    det = _custom("global_unicode", re.compile(r"(?u)zq\d+"), _always)
    register(det)
    try:
        found = Scrubber(detectors=[det.name]).scan("x zq\u0661\u0662 zq12")
        assert [(m.start, m.end) for m in found] == [(2, 6), (7, 11)]
    finally:
        _REGISTRY.pop(det.name, None)


def test_custom_detectors_are_found() -> None:
    dets = [CUSTOM[n]() for n in CUSTOM]
    for d in dets:
        register(d)
    try:
        s = Scrubber(detectors=[d.name for d in dets])
        found = {m.name for t in CUSTOM_TEXTS for m in s.scan(t) if m.valid}
        assert found == {d.name for d in dets}
        assert s.clean("pin \u0661\u0662\u0663\u0664 ok") == "pin {{SCOPED_UNICODE}} ok"
        refs = Scrubber(detectors=["_test_ref_prefix", "_test_ref_repeat"])
        assert refs.clean("code 7777 and 778") == "code {{REF_REPEAT}} and {{REF_PREFIX}}"
        cond = Scrubber(detectors=["_test_conditional"])
        assert cond.clean("<ABC1> ABC2 <ABC3") == "{{CONDITIONAL}} {{CONDITIONAL}} <{{CONDITIONAL}}"
        flags = Scrubber(detectors=["_test_global_ascii", "_test_unicode_next"])
        text = "zq1 zq1\u00e9\u00e9 zq12"
        assert flags.clean(text) == "{{GLOBAL_ASCII}} {{UNICODE_NEXT}} {{GLOBAL_ASCII}}"
    finally:
        for d in dets:
            _REGISTRY.pop(d.name, None)


def test_raising_detectors_do_not_change_other_results() -> None:
    # Validators that raise are caught by the engine; on a corpus where they
    # never match, the results must equal the reference exactly.
    dets = [_RaisingValidate(), _RaisingNormalize(), _RaisingGrouped()]
    for d in dets:
        register(d)
    try:
        _check(
            lambda: Scrubber(detectors=[*ALL, *(d.name for d in dets)], stable_tokens=True), CORPUS
        )
    finally:
        for d in dets:
            _REGISTRY.pop(d.name, None)


def test_corpus_exercises_context_keywords(monkeypatch: pytest.MonkeyPatch) -> None:
    # Some corpus texts put a keyword before a tied value, so the comparisons
    # above cover the keyword step and not only the plain tie-break.
    with_context = Scrubber(detectors=ALL)
    for det in get_registry().values():
        if det.needs_context is None:
            monkeypatch.setattr(type(det), "context", ())
    plain = Scrubber(detectors=ALL)
    changed = [t for t in CORPUS if with_context.scan(t) != plain.scan(t)]
    assert len(changed) > 5
