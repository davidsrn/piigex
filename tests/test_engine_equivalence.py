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
from collections.abc import Callable
from pathlib import Path

import pytest
from _engine_reference import ReferenceEngine
from test_engine_robust import _RaisingGrouped, _RaisingNormalize, _RaisingValidate

from piigex import Scrubber
from piigex.detectors import _REGISTRY, get_registry, register
from piigex.detectors.base import Detector
from piigex.presets import SECRET_DETECTORS

TESTS = Path(__file__).parent
SEPARATORS = [" ", " ", " ", "\n", "\t", ", ", "-", ".", "/", ":", "=", '"', "'", "(", ")"]
SEPARATORS += ["@", "+", "_", "\r\n", "\\n", "; ", " - ", "  ", "#", "|", " "]
# Accented letters, a non-ASCII digit, superscript, CJK, Kelvin sign, dotted I,
# long s, emoji, no-break space, fullwidth digit and a Spanish N with tilde.
UNICODE = ["é", "Ñ", "ß", "٣", "²", "東", "K", "İ"]
UNICODE += ["ſ", "\U0001f600", " ", "１", "ñ"]
PROSE = ["the", "account", "was", "opened", "by", "Ana", "on", "Monday", "and", "closed"]
PROSE += ["later", "with", "no", "reason", "given"]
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
        return s[:i] + rng.choice([" ", "-", ".", "/"]) + s[i:]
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
                piece = " ".join(rng.choices(PROSE, k=rng.randint(1, 6)))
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
    # Every literal at least once, in shuffled groups of eight.
    order = lits[:]
    rng.shuffle(order)
    for i in range(0, len(order), 8):
        texts.append("".join(v + rng.choice(SEPARATORS) for v in order[i : i + 8]))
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
}


def _check(s: Scrubber, texts: list[str]) -> None:
    ref = ReferenceEngine(s)
    for text in texts:
        got = s.scan(text)
        want = ref.scan(text)
        assert got == want, f"scan differs on {text!r}"


@pytest.mark.parametrize("config", list(CONFIGS))
def test_scan_matches_reference(config: str) -> None:
    _check(CONFIGS[config](), CORPUS)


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


class _BackrefDetector(Detector):
    # A group reference cannot sit inside the engine's lookbehind wrapper, so the
    # engine must fall back to a plain alternation and still agree.
    name = "_test_backref"
    token = "BACKREF"
    region = "intl"
    feasibility = "high"
    default_enabled = False
    pattern = re.compile(r"(?<![A-Za-z])(?P<_test_backref_q>['\"])[A-Z]{3}(?P=_test_backref_q)")

    def validate(self, candidate: str) -> bool:
        return True


class _NullableDetector(Detector):
    # Can match the empty string, so no first character can be derived for it.
    name = "_test_nullable"
    token = "NULLABLE"
    region = "intl"
    feasibility = "high"
    default_enabled = False
    pattern = re.compile(r"(?<=\$)\d*")

    def validate(self, candidate: str) -> bool:
        return bool(candidate)


@pytest.mark.parametrize("extra", [_BackrefDetector, _NullableDetector])
def test_engine_fallbacks_match_reference(extra: type[Detector]) -> None:
    det = extra()
    register(det)
    try:
        s = Scrubber(detectors=[det.name, "intl_email", "intl_iban", "us_ssn"])
        texts = ['say "ABC" to $12 and $', "x'QQQ'y $ a@b.co", "$$1 'ABC\" GB29NWBK60161331926819"]
        _check(s, texts + CORPUS[:150])
        assert any(m.name == det.name for t in texts for m in s.scan(t))
    finally:
        _REGISTRY.pop(det.name, None)


def test_raising_detectors_do_not_change_other_results() -> None:
    # Validators that raise are caught by the engine; on a corpus where they
    # never match, the results must equal the reference exactly.
    dets = [_RaisingValidate(), _RaisingNormalize(), _RaisingGrouped()]
    for d in dets:
        register(d)
    try:
        s = Scrubber(detectors=[*ALL, *(d.name for d in dets)], stable_tokens=True)
        _check(s, CORPUS)
    finally:
        for d in dets:
            _REGISTRY.pop(d.name, None)
