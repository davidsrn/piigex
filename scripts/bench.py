"""Throughput benchmark for piigex.

Builds a deterministic synthetic corpus and reports MB/s for a few Scrubber
configurations. All values in it are fictional. Not part of the package and not
run by the test suite.

Run from the repo root:

    python scripts/bench.py            # 10 MB corpus, 3 runs per case
    python scripts/bench.py --mb 2 --runs 1
    python scripts/bench.py --corpus transcript --configs default,all,regions_us
    python scripts/bench.py --adversarial-kb 200
    python scripts/bench.py --profile  # cProfile top 10 of one Scrubber().scan

1 MB here is 1,000,000 characters. The mixed corpus is ASCII, so characters
equal bytes there; the transcript corpus has a few non-ASCII words. The script
corpus is mostly CJK, Korean, Thai, Cyrillic and Arabic text, and the French
corpus puts a no-break space before most punctuation, so it runs the engine's
fold and floor scans.
"""

from __future__ import annotations

import argparse
import cProfile
import io
import platform
import pstats
import random
import statistics
import string
import sys
import time
from collections.abc import Callable

from piigex import Scrubber
from piigex.detectors import get_detectors, get_registry
from piigex.presets import SECRET_DETECTORS

SEED = 20261209
WARMUP_CHARS = 100_000

# Mixed corpus: prose, log lines and JSON-like lines with a fixed set of samples.

SAMPLES: list[str] = [
    "DE89370400440532013000",
    "GB29NWBK60161331926819",
    "ES9121000418450200051332",
    "ES91 2100 0418 4502 0005 1332",
    "alice@example.com",
    "bob.smith+billing@example.org",
    "12345678Z",
    "4111111111111111",
    "4111 1111 1111 1111",
    "192.168.10.24",
]

WORDS = (  # noqa: SIM905
    "the a an customer account payment invoice order shipment request support "
    "agent ticket reference please confirm update address contact number email "
    "transfer balance due date review approved pending refund team meeting notes "
    "follow up next week thanks regards issue resolved escalated priority low high"
).split()

LOG_LEVELS = ["INFO", "DEBUG", "WARN", "ERROR"]
SERVICES = ["api", "billing", "auth", "worker", "gateway"]
JSON_KEYS = ["user", "note", "status", "ref", "contact", "message"]


def _sentence(rng: random.Random) -> str:
    n = rng.randint(6, 18)
    words = [rng.choice(WORDS) for _ in range(n)]
    if rng.random() < 0.3:
        words.insert(rng.randint(0, n), rng.choice(SAMPLES))
    return " ".join(words).capitalize() + "."


def _prose_line(rng: random.Random) -> str:
    return " ".join(_sentence(rng) for _ in range(rng.randint(1, 4)))


def _log_line(rng: random.Random) -> str:
    ts = (
        f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}T"
        f"{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:{rng.randint(0, 59):02d}Z"
    )
    level = rng.choice(LOG_LEVELS)
    service = rng.choice(SERVICES)
    msg = " ".join(rng.choice(WORDS) for _ in range(rng.randint(3, 10)))
    extra = f" value={rng.choice(SAMPLES)}" if rng.random() < 0.25 else ""
    return (
        f"{ts} {level} [{service}] req={rng.randint(10000, 99999)} "
        f"ms={rng.randint(1, 2000)} {msg}{extra}"
    )


def _json_line(rng: random.Random) -> str:
    fields = []
    for key in rng.sample(JSON_KEYS, rng.randint(2, 5)):
        if rng.random() < 0.3:
            value = rng.choice(SAMPLES)
        else:
            value = " ".join(rng.choice(WORDS) for _ in range(rng.randint(1, 6)))
        fields.append(f'"{key}": "{value}"')
    fields.append(f'"id": {rng.randint(1, 10**6)}')
    return "{" + ", ".join(fields) + "}"


def build_corpus(mb: float, seed: int = SEED) -> str:
    rng = random.Random(seed)
    target = int(mb * 1_000_000)
    makers = [_prose_line, _log_line, _json_line]
    lines: list[str] = []
    size = 0
    while size < target:
        line = rng.choice(makers)(rng)
        lines.append(line)
        size += len(line) + 1
    return "\n".join(lines)[:target]


# Transcript corpus: User and Assistant turns of prose, code, JSON lines and
# lines of identifiers (valid and checksum-failing IBANs, cards, a Spanish DNI,
# SSN-shaped numbers, IPv4 and IPv6 addresses, digit runs, phones, dates,
# amounts and hex strings).

T_WORDS = (  # noqa: SIM905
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
T_UNICODE_WORDS = ["café", "Müller", "naïve", "Ñandú", "Ελλάδα", "東京", "Łódź", "smörgåsbord"]
T_NAMES = ["ana", "luis", "marta", "john", "emma", "pierre", "sofia", "jan", "eva", "noah"]
T_DOMAINS = ["example.com", "example.org", "mail.example.net", "corp.example.io"]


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


def _t_sentence(rng: random.Random) -> str:
    n = rng.randint(6, 18)
    words = [rng.choice(T_WORDS) for _ in range(n)]
    if rng.random() < 0.15:
        words[rng.randrange(n)] = rng.choice(T_UNICODE_WORDS)
    words[0] = words[0].capitalize()
    return " ".join(words) + rng.choice([".", ".", ".", "?", "!"])


def _pii(rng: random.Random) -> str:
    kind = rng.randrange(12)
    if kind == 0:
        return f"{rng.choice(T_NAMES)}.{rng.choice(T_NAMES)}@{rng.choice(T_DOMAINS)}"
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


def _t_prose_line(rng: random.Random) -> str:
    parts = [_t_sentence(rng) for _ in range(rng.randint(1, 3))]
    if rng.random() < 0.35:
        words = parts[-1].split()
        words.insert(rng.randrange(len(words) + 1), _pii(rng))
        parts[-1] = " ".join(words)
    return " ".join(parts)


def _t_json_line(rng: random.Random) -> str:
    return (
        f'{{"id": {rng.randint(1, 10**9)}, "user": "{rng.choice(T_NAMES)}", '
        f'"email": "{rng.choice(T_NAMES)}@{rng.choice(T_DOMAINS)}", '
        f'"ip": "10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}", '
        f'"note": "{_t_sentence(rng)}", "ts": "2026-0{rng.randint(1, 9)}-1{rng.randint(0, 9)}"}}'
    )


def _t_code_line(rng: random.Random) -> str:
    name = rng.choice(T_WORDS) + "_" + rng.choice(T_WORDS)
    return rng.choice(
        [
            f"def {name}(x, y=None):",
            f"    return {name}(x) + {rng.randint(0, 9999)}",
            f"    if len(items) > {rng.randint(1, 64)}: raise ValueError('{rng.choice(T_WORDS)}')",
            f"const {name} = await fetch(`/api/v1/{rng.choice(T_WORDS)}/${{id}}`);",
            f"SELECT * FROM {rng.choice(T_WORDS)} WHERE id = {rng.randint(1, 10**6)};",
            f"# {_t_sentence(rng)}",
            f"commit {''.join(rng.choices(string.hexdigits.lower(), k=40))}",
            f"    {name}.append(0x{rng.randrange(16**8):08X})",
        ]
    )


def build_transcript(mb: float, seed: int = 7) -> str:
    rng = random.Random(seed)
    target = int(mb * 1_000_000)
    out: list[str] = []
    total = 0
    while total < target:
        role = rng.choice(["User", "Assistant"])
        r = rng.random()
        if r < 0.55:
            line = f"{role}: {_t_prose_line(rng)}"
        elif r < 0.75:
            line = _t_code_line(rng)
        elif r < 0.9:
            line = _t_json_line(rng)
        else:
            line = " ".join(_pii(rng) for _ in range(rng.randint(1, 4)))
        out.append(line)
        total += len(line) + 1
    return "\n".join(out)[:target]


# Script corpus: short lines in Japanese, Chinese, Korean, Thai, Russian and Arabic
# with ASCII samples glued to the text or set apart by spaces. It holds no character
# the engine folds, so it times the patterns alone. The script_folded corpus also
# puts full-width punctuation, Thai or Arabic-Indic digits or an ideographic space
# in a fifth of the lines, so the whole text takes the fold and floor scans.

S_WORDS = {
    "ja": ["メール", "お問い合わせ", "請求書", "担当", "確認", "お願いします", "口座", "支払い"],
    "zh": ["请把", "发票", "发送到", "谢谢", "账户", "付款", "客户", "联系"],
    "ko": ["이메일", "으로", "보내주세요", "계좌", "결제", "고객", "확인", "감사합니다"],
    "th": ["ติดต่อ", "ขอบคุณ", "บัญชี", "ชำระเงิน", "ลูกค้า", "อีเมล", "โทร", "ยืนยัน"],
    "ru": ["Счёт", "оплачен", "Пишите", "на", "клиент", "платёж", "номер", "спасибо"],
    "ar": ["رقم", "الحساب", "شكرا", "العميل", "الدفع", "البريد", "تأكيد", "مرحبا"],
}
S_GLUE = {"ja": "", "zh": "", "ko": " ", "th": "", "ru": " ", "ar": " "}
# Full-width colon, comma and parentheses, an ideographic space, Thai and
# Arabic-Indic digits.
S_FOLDABLE = ["\uff1a", "\uff0c", "\uff08\u62c5\u5f53\uff09", "\u3000"]
S_FOLDABLE += ["\u0e51\u0e52", "\u0661\u0662"]


def _s_line(rng: random.Random, foldable: bool) -> str:
    lang = rng.choice(sorted(S_WORDS))
    words = [rng.choice(S_WORDS[lang]) for _ in range(rng.randint(3, 10))]
    if rng.random() < 0.4:
        sample = rng.choice(SAMPLES)
        sep = rng.choice(["", " "]) if S_GLUE[lang] == "" else " "
        words.insert(rng.randint(0, len(words)), sep + sample + sep)
    if foldable and rng.random() < 0.2:
        words.insert(rng.randint(0, len(words)), rng.choice(S_FOLDABLE))
    return S_GLUE[lang].join(words)


def build_script(mb: float, seed: int = 11, *, foldable: bool = False) -> str:
    rng = random.Random(seed)
    target = int(mb * 1_000_000)
    lines: list[str] = []
    size = 0
    while size < target:
        line = _s_line(rng, foldable)
        lines.append(line)
        size += len(line) + 1
    return "\n".join(lines)[:target]


# NBSP-heavy French: a no-break space before ":", ";", "?", "!" and inside
# guillemets, a narrow no-break space in amounts, and samples whose groups are
# split by no-break spaces.

F_WORDS = (  # noqa: SIM905
    "le la les un une des facture paiement client compte virement montant total reçu "
    "échéance merci cordialement bonjour référence numéro adresse courriel envoyer "
    "veuillez trouver ci-joint votre notre pour avec dans sur réglé dossier commande"
).split()
F_SAMPLES = [
    "ES91\u00a02100\u00a00418\u00a04502\u00a00005\u00a01332",
    "DE89\u00a03704\u00a00044\u00a00532\u00a00130\u00a000",
    "4111\u202f1111\u202f1111\u202f1111",
    "12345678Z",
    "alice@example.com",
    "GB29NWBK60161331926819",
]


def _f_sentence(rng: random.Random) -> str:
    words = [rng.choice(F_WORDS) for _ in range(rng.randint(5, 14))]
    if rng.random() < 0.3:
        words.insert(rng.randint(0, len(words)), rng.choice(F_SAMPLES))
    if rng.random() < 0.3:
        amount = f"{rng.randint(1, 999)}\u202f{rng.randint(0, 999):03d},{rng.randint(0, 99):02d}"
        words.insert(rng.randint(0, len(words)), amount + "\u00a0€")
    if rng.random() < 0.2:
        words.insert(rng.randint(0, len(words)), "«\u00a0" + rng.choice(F_WORDS) + "\u00a0»")
    text = " ".join(words).capitalize()
    return text + rng.choice(["\u00a0:", "\u00a0;", "\u00a0?", "\u00a0!", "."])


def build_french(mb: float, seed: int = 13) -> str:
    rng = random.Random(seed)
    target = int(mb * 1_000_000)
    lines: list[str] = []
    size = 0
    while size < target:
        line = " ".join(_f_sentence(rng) for _ in range(rng.randint(1, 4)))
        lines.append(line)
        size += len(line) + 1
    return "\n".join(lines)[:target]


def build_adversarial(kb: int) -> str:
    # IBAN-like groups that fail the checksum: every group starts a candidate
    # that is rejected, and the scan retries from the next character.
    size = kb * 1000
    return ("AB12 " * (size // 5 + 1))[:size]


CORPORA: dict[str, Callable[[float], str]] = {
    "mixed": build_corpus,
    "transcript": build_transcript,
    "script": build_script,
    "script_folded": lambda mb: build_script(mb, foldable=True),
    "french": build_french,
}

CONFIGS: dict[str, Callable[[], Scrubber]] = {
    "default": lambda: Scrubber(),
    "stable": lambda: Scrubber(stable_tokens=True),
    "all": lambda: Scrubber(detectors=sorted(get_registry())),
    "regions_us": lambda: Scrubber(regions=["us"]),
    "prefer_us": lambda: Scrubber(prefer=["us"]),
    "validate_false": lambda: Scrubber(validate=False),
    "secrets": lambda: Scrubber(detectors=list(SECRET_DETECTORS)),
}
CONFIG_LABELS = {
    "default": "`Scrubber().clean` ({n_default} detectors)",
    "stable": "`Scrubber(stable_tokens=True).clean`",
    "all": "`Scrubber(detectors=<all>).clean` ({n_all} detectors)",
    "regions_us": '`Scrubber(regions=["us"]).clean`',
    "prefer_us": '`Scrubber(prefer=["us"]).clean`',
    "validate_false": "`Scrubber(validate=False).clean`",
    "secrets": "`Scrubber(detectors=SECRET_DETECTORS).clean`",
}


def _check_samples() -> None:
    scrubber = Scrubber()
    missing = [s for s in SAMPLES if not any(m.valid for m in scrubber.scan(f" {s} "))]
    if missing:
        sys.exit(f"bench: samples not detected by the default Scrubber: {missing}")


def _time_runs(fn: Callable[[str], object], text: str, runs: int) -> tuple[list[float], object]:
    # One untimed warm-up call on the start of the text first, so lazy work
    # (regex compilation, validator imports) is not timed.
    fn(text[:WARMUP_CHARS])
    times: list[float] = []
    result: object = None
    for _ in range(runs):
        t0 = time.perf_counter()
        result = fn(text)
        times.append(time.perf_counter() - t0)
    return times, result


def _profile(scrubber: Scrubber, text: str, size_mb: float) -> None:
    scrubber.scan(text[:WARMUP_CHARS])
    profiler = cProfile.Profile()
    profiler.enable()
    scrubber.scan(text)
    profiler.disable()
    out = io.StringIO()
    stats = pstats.Stats(profiler, stream=out)
    print(f"cProfile of Scrubber().scan on {size_mb:.2f} MB, sorted by own time:")
    stats.sort_stats("tottime").print_stats(10)
    print(out.getvalue())


def _cases(configs: list[str] | None) -> list[tuple[str, Callable[[str], object]]]:
    labels = {
        k: v.format(n_default=len(get_detectors()), n_all=len(get_registry()))
        for k, v in CONFIG_LABELS.items()
    }
    if configs is None:
        default = Scrubber()
        return [
            (labels["default"], default.clean),
            (labels["stable"], CONFIGS["stable"]().clean),
            (labels["all"], CONFIGS["all"]().clean),
            ("`Scrubber().scan`", default.scan),
        ]
    return [(labels[name], CONFIGS[name]().clean) for name in configs]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="piigex throughput benchmark")
    parser.add_argument("--mb", type=float, default=10.0, help="corpus size in MB")
    parser.add_argument("--runs", type=int, default=3, help="timed runs per case")
    parser.add_argument(
        "--corpus",
        choices=sorted(CORPORA),
        default="mixed",
        help="mixed: prose, logs and JSON with a fixed sample list (default); "
        "transcript: chat turns, code and JSON with generated identifiers; "
        "script: CJK, Korean, Thai, Russian and Arabic lines with ASCII samples; "
        "script_folded: the same with full-width punctuation in some lines; "
        "french: French prose with no-break spaces",
    )
    parser.add_argument(
        "--configs",
        help="comma-separated Scrubber configs to time with clean(), from: "
        + ", ".join(CONFIGS)
        + ". Default: default, stable and all with clean(), plus default with scan()",
    )
    parser.add_argument(
        "--adversarial-kb",
        type=int,
        default=0,
        help="also time every case on this many KB of repeated 'AB12 ' groups (default 0: off)",
    )
    parser.add_argument(
        "--profile",
        action="store_true",
        help="profile one Scrubber().scan and print the top 10 functions instead of timing",
    )
    args = parser.parse_args(argv)
    if args.mb <= 0 or args.runs < 1 or args.adversarial_kb < 0:
        parser.error("--mb must be positive, --runs at least 1, --adversarial-kb at least 0")
    configs: list[str] | None = None
    if args.configs:
        configs = [c for c in args.configs.split(",") if c]
        unknown = [c for c in configs if c not in CONFIGS]
        if unknown:
            parser.error(f"unknown configs: {', '.join(unknown)}")

    _check_samples()
    text = CORPORA[args.corpus](args.mb)
    size_mb = len(text) / 1_000_000

    if args.profile:
        _profile(Scrubber(), text, size_mb)
        return 0
    cases = _cases(configs)
    adversarial = build_adversarial(args.adversarial_kb) if args.adversarial_kb else ""
    valid_matches: int | None = None

    print(
        f"Corpus: {args.corpus}, {size_mb:.2f} MB, {text.count(chr(10)) + 1} lines, "
        f"{args.runs} runs per case after a warm-up. "
        f"Python {platform.python_version()} on {platform.system()} {platform.release()}."
    )
    print()
    print("| Case | Best MB/s | Median MB/s | Best time (s) |")
    print("|---|---:|---:|---:|")
    for label, fn in cases:
        inputs = [(label, text)]
        if adversarial:
            inputs.append((f"{label} on {args.adversarial_kb} KB of `AB12 `", adversarial))
        for row, data in inputs:
            times, result = _time_runs(fn, data, args.runs)
            if valid_matches is None and isinstance(result, list):
                valid_matches = len([m for m in result if m.valid])
            mb = len(data) / 1_000_000
            best = min(times)
            median = statistics.median(times)
            print(f"| {row} | {mb / best:.2f} | {mb / median:.2f} | {best:.2f} |")
            sys.stdout.flush()
    if valid_matches is not None:
        print()
        print(f"Valid default Scrubber matches in the corpus: {valid_matches}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
