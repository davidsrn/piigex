"""Precision probe: how often the default Scrubber redacts values that are not PII.

Each row draws random values from a fixed seed, puts each in a short text and
counts the texts in which scan() returns a valid match. It prints rates and
detector names only, never a value.

Run from the repo root:

    python scripts/precision_probe.py            # 20,000 values per row
    python scripts/precision_probe.py --n 2000 --rows lat,backup,bic
"""

from __future__ import annotations

import argparse
import random
import sys
from collections import Counter
from collections.abc import Callable, Iterator
from datetime import date, datetime, timedelta, timezone

from piigex import Scrubber

SEED = 20261210
N = 20_000

BIC_WORDS = (  # noqa: SIM905
    "ACTIVITY ARGUMENT BINDINGS CONTROLS CUSTOMER DATABASE DEADLINE DOCUMENT FILENAME "
    "HEADLINE HOMEPAGE HOSTNAME LANGUAGE MESSAGES MODIFIED MONITORS OPERATOR PACKAGES "
    "PIPELINE PLATFORM PROPERTY REDIRECT REGISTER RELEASED REQUESTS SETTINGS SNAPSHOT "
    "SUBJECTS SUPPLIER TEMPLATE TERMINAL UNSIGNED UPLOADED USERNAME WARNINGS"
).split()

_EPOCH_LO = int(datetime(2023, 1, 1, tzinfo=timezone.utc).timestamp())
_EPOCH_HI = int(datetime(2027, 12, 31, 23, 59, 59, tzinfo=timezone.utc).timestamp())
_DATE_LO = date(1950, 1, 1)
_DATE_DAYS = (date(2030, 12, 31) - _DATE_LO).days


def _digits(rng: random.Random, k: int) -> str:
    return "".join(rng.choice("0123456789") for _ in range(k))


def _epoch_s(rng: random.Random) -> int:
    return rng.randint(_EPOCH_LO, _EPOCH_HI)


def _row_id(k: int) -> Callable[[random.Random], str]:
    return lambda rng: f"id {_digits(rng, k)} ok"


ROWS: dict[str, tuple[str, Callable[[random.Random], str]]] = {
    **{f"id{k}": (f"id <{k} digits> ok", _row_id(k)) for k in range(7, 14)},
    "epoch_s": ("id <epoch s> ok", lambda rng: f"id {_epoch_s(rng)} ok"),
    "epoch_ms": (
        "id <epoch ms> ok",
        lambda rng: f"id {rng.randint(_EPOCH_LO * 1000, _EPOCH_HI * 1000 + 999)} ok",
    ),
    "yyyymmdd": (
        "id <YYYYMMDD> ok",
        lambda rng: f"id {(_DATE_LO + timedelta(rng.randint(0, _DATE_DAYS))):%Y%m%d} ok",
    ),
    "lat": ("lat -3.<7 digits>", lambda rng: f"lat -3.{_digits(rng, 7)}"),
    "t": ("t=<epoch s>.<4 digits>", lambda rng: f"t={_epoch_s(rng)}.{_digits(rng, 4)}"),
    "backup": (
        "backup.2024.12.10.<9 digits>",
        lambda rng: f"backup.2024.12.10.{_digits(rng, 9)}",
    ),
}


def texts(row: str, n: int = N, seed: int = SEED) -> Iterator[list[str]]:
    # One list of texts per value; a value counts when any of its texts is redacted.
    # All rows share one generator in ROWS order, so a row's values do not depend
    # on which rows are printed.
    if row == "bic":
        for word in BIC_WORDS:
            yield [word, f"class {word}:"]
        return
    rng = random.Random(seed)
    for name, (_label, make) in ROWS.items():
        if name == row:
            for _ in range(n):
                yield [make(rng)]
            return
        for _ in range(n):
            make(rng)
    raise ValueError(f"unknown row {row!r}")


def redacted(
    scrubber: Scrubber, row: str, n: int = N, seed: int = SEED
) -> tuple[int, int, Counter[str]]:
    # (values redacted, values drawn, detector names of the valid matches)
    hits = 0
    total = 0
    names: Counter[str] = Counter()
    for group in texts(row, n, seed):
        total += 1
        found = {m.name for t in group for m in scrubber.scan(t) if m.valid}
        if found:
            hits += 1
            names.update(found)
    return hits, total, names


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="piigex precision probe")
    parser.add_argument("--n", type=int, default=N, help="values per row")
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument("--rows", default=",".join([*ROWS, "bic"]), help="comma-separated rows")
    args = parser.parse_args(argv)
    scrubber = Scrubber()
    for row in args.rows.split(","):
        hits, total, names = redacted(scrubber, row, args.n, args.seed)
        label = "BIC word set, bare and as class WORD:" if row == "bic" else ROWS[row][0]
        top = ", ".join(f"{name} {count}" for name, count in names.most_common(3))
        if row == "bic":
            print(f"{label}: {hits} of {total}  {top}")
        else:
            print(f"{label}: {100 * hits / total:.2f}%  {top}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
