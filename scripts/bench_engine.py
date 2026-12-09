"""Throughput benchmark for the scan engine on a deterministic synthetic corpus.

All values are fictional. Run from the repo root:

    python scripts/bench_engine.py                     # 2 MB and 10 MB, every config
    python scripts/bench_engine.py --sizes 1 --configs default,all
    python scripts/bench_engine.py --adversarial-kb 200

Each line prints MB/s for Scrubber.clean() on one corpus. The corpus mixes prose,
chat transcript turns, emails, IBANs, national IDs, IPs, digit runs, JSON-ish lines
and code. The adversarial case repeats IBAN-like "AB12 " groups, which make every
group start an invalid candidate that the engine rescans from the next character.
"""

from __future__ import annotations

import argparse
import random
import string
import sys
import time
from collections.abc import Callable

from piigex import Scrubber
from piigex.detectors import get_registry
from piigex.presets import SECRET_DETECTORS

WORDS = (
    "the a of to and in is it you that he was for on are with as I his they be at one "
    "have this from or had by not word but what some we can out other were all there "
    "when up use your how said an each she which do their time if will way about many "
    "then them write would like so these her long make thing see him two has look more "
    "day could go come did number sound no most people my over know water than call "
    "first who may down side been now find any new work part take get place made live "
    "where after back little only round man year came show every good me give our under "
    "name very through just form sentence great think say help low line differ turn cause "
    "much mean before move right boy old too same tell does set three want air well also "
    "play small end put home read hand port large spell add even land here must big high "
    "such follow act why ask men change went light kind off need house picture try us "
    "again animal point mother world near build self earth father head stand own page "
    "refactor function deploy cluster request response token latency invoice customer "
    "account balance transfer schedule meeting report quarterly budget review approve"
).split()
UNICODE_WORDS = ["café", "Müller", "naïve", "Ñandú", "Ελλάδα", "東京", "Łódź", "smörgåsbord"]
NAMES = ["ana", "luis", "marta", "john", "emma", "pierre", "sofia", "jan", "eva", "noah"]
DOMAINS = ["example.com", "example.org", "mail.example.net", "corp.example.io"]


def _luhn_digit(body: str) -> str:
    total = 0
    for i, ch in enumerate(reversed(body)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return str((10 - total % 10) % 10)


def _iban(rng: random.Random, valid: bool) -> str:
    cc, bban = rng.choice(
        [
            ("DE", "".join(rng.choices(string.digits, k=18))),
            ("NL", "ABNA" + "".join(rng.choices(string.digits, k=10))),
            ("GB", "WEST" + "".join(rng.choices(string.digits, k=14))),
        ]
    )
    digits = "".join(str(int(c, 36)) for c in bban + cc + "00")
    check = 98 - int(digits) % 97
    if not valid:
        check = (check + 1) % 100
    raw = f"{cc}{check:02d}{bban}"
    if rng.random() < 0.5:
        return " ".join(raw[i : i + 4] for i in range(0, len(raw), 4))
    return raw


def _card(rng: random.Random) -> str:
    body = "4" + "".join(rng.choices(string.digits, k=14))
    num = body + _luhn_digit(body)
    if rng.random() < 0.5:
        return " ".join(num[i : i + 4] for i in range(0, 16, 4))
    return num


def _dni(rng: random.Random) -> str:
    n = rng.randrange(10_000_000, 99_999_999)
    return f"{n}{'TRWAGMYFPDXBNJZSQVHLCKE'[n % 23]}"


def _sentence(rng: random.Random) -> str:
    n = rng.randint(6, 18)
    words = [rng.choice(WORDS) for _ in range(n)]
    if rng.random() < 0.15:
        words[rng.randrange(n)] = rng.choice(UNICODE_WORDS)
    words[0] = words[0].capitalize()
    return " ".join(words) + rng.choice([".", ".", ".", "?", "!"])


def _pii(rng: random.Random) -> str:
    kind = rng.randrange(12)
    if kind == 0:
        return f"{rng.choice(NAMES)}.{rng.choice(NAMES)}@{rng.choice(DOMAINS)}"
    if kind == 1:
        return _iban(rng, valid=rng.random() < 0.7)
    if kind == 2:
        return _card(rng)
    if kind == 3:
        return _dni(rng)
    if kind == 4:
        return f"{rng.randint(100, 665)}-{rng.randint(10, 99)}-{rng.randint(1000, 9999)}"
    if kind == 5:
        return ".".join(str(rng.randint(0, 255)) for _ in range(4))
    if kind == 6:
        return ":".join(f"{rng.randrange(65536):x}" for _ in range(8))
    if kind == 7:
        return "".join(rng.choices(string.digits, k=rng.randint(4, 16)))
    if kind == 8:
        return f"+34 6{rng.randint(10, 99)} {rng.randint(100, 999)} {rng.randint(100, 999)}"
    if kind == 9:
        return f"{rng.randint(2000, 2030)}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}"
    if kind == 10:
        return f"{rng.randint(1, 99999)}.{rng.randint(0, 99):02d} EUR"
    return "".join(rng.choices(string.hexdigits.lower(), k=40))


def _prose_line(rng: random.Random) -> str:
    parts = [_sentence(rng) for _ in range(rng.randint(1, 3))]
    if rng.random() < 0.35:
        words = parts[-1].split()
        words.insert(rng.randrange(len(words) + 1), _pii(rng))
        parts[-1] = " ".join(words)
    return " ".join(parts)


def _json_line(rng: random.Random) -> str:
    return (
        f'{{"id": {rng.randint(1, 10**9)}, "user": "{rng.choice(NAMES)}", '
        f'"email": "{rng.choice(NAMES)}@{rng.choice(DOMAINS)}", '
        f'"ip": "10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}", '
        f'"note": "{_sentence(rng)}", "ts": "2026-0{rng.randint(1, 9)}-1{rng.randint(0, 9)}"}}'
    )


def _code_line(rng: random.Random) -> str:
    name = rng.choice(WORDS) + "_" + rng.choice(WORDS)
    return rng.choice(
        [
            f"def {name}(x, y=None):",
            f"    return {name}(x) + {rng.randint(0, 9999)}",
            f"    if len(items) > {rng.randint(1, 64)}: raise ValueError('{rng.choice(WORDS)}')",
            f"const {name} = await fetch(`/api/v1/{rng.choice(WORDS)}/${{id}}`);",
            f"SELECT * FROM {rng.choice(WORDS)} WHERE id = {rng.randint(1, 10**6)};",
            f"# {_sentence(rng)}",
            f"commit {''.join(rng.choices(string.hexdigits.lower(), k=40))}",
            f"    {name}.append(0x{rng.randrange(16**8):08X})",
        ]
    )


def corpus(size_bytes: int, seed: int = 7) -> str:
    rng = random.Random(seed)
    out: list[str] = []
    total = 0
    while total < size_bytes:
        role = rng.choice(["User", "Assistant"])
        r = rng.random()
        if r < 0.55:
            line = f"{role}: {_prose_line(rng)}"
        elif r < 0.75:
            line = _code_line(rng)
        elif r < 0.9:
            line = _json_line(rng)
        else:
            line = " ".join(_pii(rng) for _ in range(rng.randint(1, 4)))
        out.append(line)
        total += len(line) + 1
    return "\n".join(out)[:size_bytes]


def adversarial(size_bytes: int) -> str:
    return ("AB12 " * (size_bytes // 5 + 1))[:size_bytes]


CONFIGS: dict[str, Callable[[], Scrubber]] = {
    "default": lambda: Scrubber(),
    "all": lambda: Scrubber(detectors=list(get_registry())),
    "regions_us": lambda: Scrubber(regions=["us"]),
    "prefer_us": lambda: Scrubber(prefer=["us"]),
    "validate_false": lambda: Scrubber(validate=False),
    "secrets": lambda: Scrubber(detectors=list(SECRET_DETECTORS)),
}


def _mbps(s: Scrubber, text: str) -> float:
    t0 = time.perf_counter()
    s.clean(text)
    return len(text) / 1e6 / (time.perf_counter() - t0)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sizes", default="2,10", help="corpus sizes in MB, comma separated")
    ap.add_argument("--configs", default=",".join(CONFIGS))
    ap.add_argument("--adversarial-kb", type=int, default=200)
    args = ap.parse_args()
    sizes = [float(x) for x in args.sizes.split(",") if x]
    names = [x for x in args.configs.split(",") if x]
    texts = {mb: corpus(int(mb * 1e6)) for mb in sizes}
    adv = adversarial(args.adversarial_kb * 1000)
    for name in names:
        s = CONFIGS[name]()
        for mb, text in texts.items():
            print(f"{name:15s} {mb:5.1f} MB  {_mbps(s, text):8.2f} MB/s", flush=True)
        if args.adversarial_kb:
            print(f"{name:15s} adv {args.adversarial_kb} KB  {_mbps(s, adv):8.2f} MB/s", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
