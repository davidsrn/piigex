"""The folded view: character folding and the offset map (piigex._fold)."""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from types import ModuleType

import pytest

from piigex import _fold
from piigex._fold import FOLDABLE, View, fold_text

ZWSP = "\u200b"
SHY = "\u00ad"


def _generator() -> ModuleType:
    path = Path(__file__).parent.parent / "scripts" / "gen_fold_table.py"
    spec = importlib.util.spec_from_file_location("_gen_fold_table", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _expand(ranges: tuple[tuple[int, int, str, int], ...]) -> dict[int, str]:
    out: dict[int, str] = {}
    for first, last, repl, step in ranges:
        for cp in range(first, last + 1):
            out[cp] = chr(ord(repl) + cp - first) if step else repl
    return out


def test_generated_table_matches_the_generator() -> None:
    gen = _generator()
    generated = _expand(gen.entries())
    literal = _expand(_fold._RANGES)
    if sys.version_info[:2] == (3, 10):
        assert literal == generated
        assert gen.render(gen.entries()) in Path(_fold.__file__).read_text(encoding="utf-8")
    else:
        assert literal.items() <= generated.items()
    assert FOLDABLE.pattern == gen.char_class(_fold._RANGES)


@pytest.mark.parametrize(
    ("raw", "folded"),
    [
        ("a\u00a0b\u2007c\u2009d\u202fe\u3000f", "a b c d e f"),
        ("x\u2028y\u2029z", "x\ny\nz"),
        (f"{SHY}a{ZWSP}b\u200ec\u2060d\ufeff", "abcd"),
        ("\u2010\u2011\u2012\u2013\u2014\u2015\u2212", "-------"),
        ("\uff11\uff12Ａａ\uff01\uff5e", "12Aa!~"),
        ("\u0661\u0662\u06f3\u0967\u0e52", "12312"),
        ("\x85\vé\u00b2\U0001d7ce", "\x85\vé\u00b2\U0001d7ce"),
        ("plain ascii", "plain ascii"),
    ],
)
def test_fold_text(raw: str, folded: str) -> None:
    assert fold_text(raw) == folded
    assert View(raw).fold().text == folded


def test_fold_is_per_character() -> None:
    raw = f"a\u00a0{ZWSP}\u0661{SHY}b\uff11"
    for a in range(len(raw) + 1):
        for b in range(a, len(raw) + 1):
            assert fold_text(raw[a:b]) == "".join(fold_text(c) for c in raw[a:b])


def test_identity_view() -> None:
    v = View("abc")
    assert (v.original, v.text, v.changed) == ("abc", "abc", False)
    assert v.span(1, 2) == (1, 2)
    nbsp = View("a\u00a0b").fold()
    assert nbsp.changed and nbsp.text == "a b"
    assert nbsp._vs == [] and nbsp.span(0, 3) == (0, 3)


def test_removal_at_the_start() -> None:
    v = View(f"{ZWSP}{ZWSP}abc").fold()
    assert v.text == "abc"
    assert v.span(0, 3) == (2, 5)
    assert v.span(0, 1) == (2, 3)


def test_removal_in_the_middle() -> None:
    v = View(f"ab{ZWSP}cd").fold()
    assert v.text == "abcd"
    assert v.span(0, 4) == (0, 5)
    assert v.span(0, 2) == (0, 2)
    assert v.span(2, 4) == (3, 5)
    assert v.span(1, 3) == (1, 4)


def test_removal_at_the_end() -> None:
    v = View(f"abc{SHY}{ZWSP}").fold()
    assert v.text == "abc"
    assert v.span(0, 3) == (0, 3)
    assert v.span(3, 3) == (5, 5)


def test_rewrite_then_fold_composes() -> None:
    raw = f"m%40x{ZWSP}y"
    v = View(raw).rewrite(re.compile("%40"), lambda m: "@").fold()
    assert v.text == "m@xy"
    assert v.changed
    assert v.span(0, 4) == (0, len(raw))
    assert v.span(1, 2) == (1, 4)
    assert v.span(2, 4) == (4, 7)
    assert v.span(3, 4) == (6, 7)


def test_span_edge_inside_a_rewritten_run_widens() -> None:
    v = View("ab%40cd").rewrite(re.compile("%40"), lambda m: "<at>")
    assert v.text == "ab<at>cd"
    assert v.span(3, 5) == (2, 5)
    assert v.span(0, 3) == (0, 5)
    assert v.span(4, 8) == (2, 7)
    assert v.span(6, 8) == (5, 7)


def test_foldable_finds_only_foldable_characters() -> None:
    assert FOLDABLE.search("café 東京 И") is None
    assert FOLDABLE.search("x\u00a0") is not None


def test_many_distinct_foldable_characters() -> None:
    # Past a few distinct characters the text is rebuilt from the foldable runs.
    raw = "".join(chr(base + d) for base in (0x0660, 0x06F0, 0x0966) for d in range(10))
    raw = f"a{raw}\u200bb\u00a0c"
    assert len(set(raw)) > _fold._FEW
    v = View(raw).fold()
    assert v.text == "a" + "0123456789" * 3 + "b c"
    assert fold_text(raw) == v.text
    assert v.span(0, len(v.text)) == (0, len(raw))
    assert v.span(31, 32) == (32, 33)
