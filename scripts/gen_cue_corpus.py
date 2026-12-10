"""Corpus for the cue-pack invariance test (tests/test_transcript_packs.py).

The corpus holds cue lines for the seven languages that had cue lists before the packs,
a few lines with pack cues, and prose from scripts/bench.py. All names are fictional.

    python scripts/gen_cue_corpus.py              # print the corpus
    python scripts/gen_cue_corpus.py --expected   # print the candidates the packs add

The test compares capture and redaction with the packs on and off. Regenerate the expected
file after a deliberate change to the packs:

    python scripts/gen_cue_corpus.py --expected > tests/fixtures/cue_corpus_expected.txt
"""

from __future__ import annotations

import argparse
import importlib.util
import random
import sys
from collections import Counter
from pathlib import Path
from types import ModuleType

from piigex.transcript import capture, formats
from piigex.transcript.capture import NameCandidate

SEED = 20261210
LINES = 2000
FIRST = ["Anna", "Jana", "Sara", "Mette", "Ingrid", "Aino", "Ioana", "Ayşe", "Marta", "Ana", "Jo"]
LAST = [
    "Kowalska",
    "Nováková",
    "Lindqvist",
    "Nielsen",
    "Hansen",
    "Virtanen",
    "Popescu",
    "Yılmaz",
    "Núñez",
    "Ruiz",
    "Park",
]
# Given names that are also words of a pack language, from the cue-pack spec.
PACK_WORDS = ["Liv", "Deniz", "Maj", "Dag", "Can", "Sol"]
HONORIFICS = [
    "Mr.",
    "Mrs",
    "Ms.",
    "Dr",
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
]
ENDINGS = ["", ".", "!", ",", " and I need help.", " Thanks!", "?"]
PACK_LINES = [
    "Nazywam się {f} {l}.",
    "Jestem {f} {l}.",
    "Cześć {f}!",
    "Pozdrawiam,\n{f} {l}",
    "Pani {f} {l} napisała.",
    "Jmenuji se {f} {l}.",
    "Ahoj {f},",
    "S pozdravem\n{f} {l}",
    "Jag heter {f} {l}.",
    "Hej {f}!",
    "Med vänliga hälsningar\n{f} {l}",
    "Jeg hedder {f} {l}.",
    "Kære {f},",
    "Jeg heter {f} {l}.",
    "Hei {f} {l},",
    "Mvh\n{f} {l}",
    "Nimeni on {f} {l}.",
    "Olen {f} {l}.",
    "Kiitos {f}!",
    "Mă numesc {f} {l}.",
    "Sunt {f} {l}.",
    "Doamna {f} {l} a venit.",
    "Benim adım {f} {l}.",
    "Merhaba {f}!",
    "Saygılarımla,\n{f} {l}",
    "Sayın {f} {l} geldi.",
]


def _bench() -> ModuleType:
    path = Path(__file__).with_name("bench.py")
    spec = importlib.util.spec_from_file_location("_cue_corpus_bench", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _name(rng: random.Random) -> str:
    r = rng.random()
    if r < 0.15:
        return rng.choice(FIRST)
    if r < 0.25:
        return f"{rng.choice(PACK_WORDS)} {rng.choice(LAST)}"
    if r < 0.3:
        return rng.choice(PACK_WORDS)
    return f"{rng.choice(FIRST)} {rng.choice(LAST)}"


def _cased(rng: random.Random, phrase: str) -> str:
    return phrase[:1].upper() + phrase[1:] if rng.random() < 0.5 else phrase


def _cue_line(rng: random.Random) -> str:
    kind = rng.randrange(5)
    name = _name(rng)
    end = rng.choice(ENDINGS)
    if kind == 0:
        return f"{_cased(rng, rng.choice(capture.STRONG_PHRASES))} {name}{end}"
    if kind == 1:
        return f"{_cased(rng, rng.choice(capture.WEAK_PHRASES))} {name}{end}"
    if kind == 2:
        return f"{rng.choice(HONORIFICS)} {name}{end}"
    if kind == 3:
        comma = "," if rng.random() < 0.3 else ""
        return f"{_cased(rng, rng.choice(capture.SALUTATION_PHRASES))}{comma} {name}{end[:1]}"
    return f"{_cased(rng, rng.choice(capture.CLOSING_PHRASES))},\n{name}"


def _pack_line(rng: random.Random) -> str:
    first = rng.choice(FIRST + PACK_WORDS)
    return rng.choice(PACK_LINES).format(f=first, l=rng.choice(LAST))


def build(seed: int = SEED) -> str:
    rng = random.Random(seed)
    lines = [_cue_line(rng) for _ in range(1500)]
    lines += [_pack_line(rng) for _ in range(150)]
    prose = _bench().build_transcript(0.05, seed=seed).split("\n")
    lines += prose[: max(LINES - len(lines), 400)]
    rng.shuffle(lines)
    return "\n".join(lines) + "\n"


def describe(c: NameCandidate) -> str:
    return "\t".join([c.name, c.strength, c.rule, ",".join(sorted(c.packs))])


def names(text: str, *, packs: bool) -> list[NameCandidate]:
    saved = capture._PACKS
    if not packs:
        capture._PACKS = ()
    try:
        return capture.capture(formats.read_segments(text, "text")).names
    finally:
        capture._PACKS = saved


def expected(text: str) -> list[str]:
    extra = Counter(names(text, packs=True)) - Counter(names(text, packs=False))
    return sorted(describe(c) for c in extra.elements())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="cue-pack invariance corpus")
    parser.add_argument("--expected", action="store_true", help="print the extra candidates")
    args = parser.parse_args(argv)
    text = build()
    out = "\n".join(expected(text)) + "\n" if args.expected else text
    sys.stdout.buffer.write(out.encode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
