"""The engine must stay well ahead of the frozen reference engine.

Both engines run on the same text in the same test, so the bound is a ratio and
holds on a slow or busy machine. The new engine measured about 15x faster on
mixed text and about 5x faster on repeated "AB12 " groups; the bounds ask for
3x and 2x, best of three runs each.
"""

from __future__ import annotations

import random
import time
from collections.abc import Callable

from _engine_reference import ReferenceEngine

from piigex import Scrubber


def _text(size: int) -> str:
    rng = random.Random(5)
    words = ["the", "account", "was", "opened", "by", "Ana", "on", "Monday", "and"]
    words += ["closed", "later", "with", "no", "reason"]
    pieces: list[str] = []
    n = 0
    while n < size:
        r = rng.random()
        if r < 0.7:
            piece = " ".join(rng.choices(words, k=rng.randint(3, 12)))
        elif r < 0.8:
            piece = f"mail {rng.choice(words)}{rng.randint(1, 99)}@example.com"
        elif r < 0.9:
            piece = "call " + "".join(rng.choices("0123456789", k=rng.randint(4, 12)))
        else:
            piece = "ref AB12 CD34 EF56 " + "".join(rng.choices("ABCDEF0123456789", k=8))
        pieces.append(piece)
        n += len(piece) + 1
    return "\n".join(pieces)


def _best(fn: Callable[[str], object], text: str) -> float:
    best = float("inf")
    for _ in range(3):
        t = time.perf_counter()
        fn(text)
        best = min(best, time.perf_counter() - t)
    return best


def test_default_scan_is_much_faster_than_reference() -> None:
    s = Scrubber()
    ref = ReferenceEngine(s)
    text = _text(40_000)
    assert s.scan(text) == ref.scan(text)
    assert _best(s.scan, text) * 3 < _best(ref.scan, text)


def test_adversarial_scan_is_much_faster_than_reference() -> None:
    s = Scrubber()
    ref = ReferenceEngine(s)
    text = "AB12 " * 1_600
    assert _best(s.scan, text) * 2 < _best(ref.scan, text)
