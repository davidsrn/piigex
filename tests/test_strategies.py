"""Redaction strategies (token, mask, keyed hash, callable), the value map and restore."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, ClassVar

import pytest

import piigex
from piigex import Match, Scrubber, TokenMap, restore
from piigex._valuemap import MAP_WARNING, TOKEN_RE
from piigex.detectors import _REGISTRY, get_registry, register
from piigex.detectors.base import Detector
from piigex.presets import SECRET_DETECTORS
from piigex.strategies import Hash, Mask, _canonical, _digest_form

# All identifiers are published test samples; names and keys are fictional.

_DNI_TABLE = "TRWAGMYFPDXBNJZSQVHLCKE"


def _dni(digits: str) -> str:
    return digits + _DNI_TABLE[int(digits) % 23]


DNI = _dni("12345678")
DNI2 = _dni("87654321")
CARD = "4111 1111 1111 1111"
IBAN = "GB29NWBK60161331926819"
IBAN_ES_SPACED = "ES91 2100 0418 4502 0005 1332"
IBAN_ES = "ES9121000418450200051332"
EMAIL = "marta.nunez@example.com"
PHONE = "+34 612 345 678"
KEY = b"piigex-test-key-0001"
KEY2 = b"piigex-test-key-0002"
ALNUM36 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

SECRET_SAMPLES: dict[str, str] = {
    "secrets_anthropic_key": "sk-ant-api03-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8_-Qr9",
    "secrets_assignment": "DB_PASSWORD=hunter22",
    "secrets_aws_access_key": "AKIA" + "ABCDEFGHIJKLMNO1",
    "secrets_cli_password": "tool --password hunter22",
    "secrets_github_token": "ghp_" + ALNUM36,
    "secrets_gitlab_token": "glpat-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn",
    "secrets_google_api_key": "AIza" + "Sy" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6_",
    "secrets_jwt": ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI0MiJ9.SigSigSig0123_-abc"),
    "secrets_openai_key": "sk-proj-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0",
    "secrets_private_key": (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAabcdefghijklmnopqrstuvwxyz0123456789+/\n"
        "QUJDREVGR0hJSktMTU5PUFFSU1RVVg==\n"
        "-----END RSA PRIVATE KEY-----"
    ),
    "secrets_slack_token": "xoxb-" + "1234567890-abcdefABCDEF",
    "secrets_stripe_key": "sk_live_" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn",
    "secrets_url_credentials": "postgres://user:hunter2@db:5432/x",
    "secrets_vendor_token": "npm_" + ALNUM36,
}


def _upper(m: Match) -> str:
    return m.name.upper()


# --- token strategy stays as it was ---------------------------------------------------------


def test_default_strategy_is_token() -> None:
    text = f"DNI {DNI} card {CARD} IBAN {IBAN}"
    assert Scrubber().clean(text) == Scrubber(strategy="token").clean(text)
    assert Scrubber().clean(text) == "DNI {{ES_DNI}} card {{CREDIT_CARD}} IBAN {{IBAN}}"
    stable = Scrubber(stable_tokens=True, strategy="token")
    assert stable.clean(f"{DNI} {DNI2} {DNI}") == "{{ES_DNI_1}} {{ES_DNI_2}} {{ES_DNI_1}}"


# --- strategy init ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "strategy",
    ["token", "mask", Mask(), Mask(keep=2, char="#"), Hash(key=KEY), _upper, lambda m: "x"],
)
def test_accepted_strategies(strategy: Any) -> None:
    Scrubber(strategy=strategy).clean(f"DNI {DNI}")


@pytest.mark.parametrize(
    "strategy,exc",
    [
        ("hash", ValueError),
        ("Token", ValueError),
        ("redact", ValueError),
        ("", ValueError),
        (Mask, TypeError),
        (Hash, TypeError),
        (42, TypeError),
        (None, TypeError),
        (b"token", TypeError),
    ],
)
def test_rejected_strategies_raise_at_init(strategy: Any, exc: type[Exception]) -> None:
    with pytest.raises(exc):
        Scrubber(strategy=strategy)


def test_hash_string_message_names_the_fix() -> None:
    with pytest.raises(ValueError, match="needs a key"):
        Scrubber(strategy="hash")


# --- mask -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "detectors,value,mask,expected",
    [
        (["intl_credit_card"], CARD, Mask(), "**** **** **** 1111"),
        (["intl_credit_card"], "4111111111111111", Mask(), "************1111"),
        (["intl_iban"], IBAN, Mask(), "******************6819"),
        (["intl_iban"], IBAN_ES_SPACED, Mask(keep=2), "**** **** **** **** **** **32"),
        (["es_dni"], DNI, Mask(), "*****678Z"),
        (["es_dni"], DNI, Mask(keep=1, char="#"), "########Z"),
        (["es_phone"], PHONE, Mask(), "+** *** **5 678"),
        (["intl_email"], EMAIL, Mask(), "*****.*****@******e.com"),
        (["intl_email"], EMAIL, Mask(keep=0, char="-"), "-----.-----@-------.---"),
    ],
)
def test_mask_keeps_separators_and_tail(
    detectors: list[str], value: str, mask: Mask, expected: str
) -> None:
    assert Scrubber(detectors=detectors, strategy=mask).clean(f"see {value} ok") == (
        f"see {expected} ok"
    )


def test_mask_string_is_default_mask() -> None:
    text = f"card {CARD}"
    assert Scrubber(strategy="mask").clean(text) == Scrubber(strategy=Mask()).clean(text)


@pytest.mark.parametrize(
    "value,mask,expected",
    [
        ("12.345.678-Z", Mask(keep=1), "**.***.***-Z"),
        ("12.345.678-Z", Mask(keep=0), "**.***.***-*"),
        ("AB-12", Mask(keep=4), "**-**"),
        ("AB-12", Mask(keep=5), "**-**"),
        ("AB-123", Mask(keep=4), "*B-123"),
        ("Núñez-1", Mask(keep=1), "*****-1"),
        ("ab\udcf1\udcfa", Mask(keep=0), "****"),
        ("+(1) a_b/c@d", Mask(keep=0, char="."), "+(.) ._./.@."),
        ("", Mask(), ""),
    ],
)
def test_mask_rule(value: str, mask: Mask, expected: str) -> None:
    assert mask._apply(value) == expected


@pytest.mark.parametrize(
    "kwargs",
    [
        {"keep": -1},
        {"keep": 1.5},
        {"keep": True},
        {"char": ""},
        {"char": "**"},
        {"char": "a"},
        {"char": "Z"},
        {"char": "7"},
        {"char": "ñ"},
        {"char": "{"},
        {"char": "}"},
        {"char": 42},
    ],
)
def test_mask_bad_arguments(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        Mask(**kwargs)


def test_mask_is_frozen() -> None:
    m = Mask()
    with pytest.raises(AttributeError):
        m.keep = 2  # type: ignore[misc]


def test_every_secrets_detector_is_masked_as_fixed_run() -> None:
    secrets = sorted(n for n, d in get_registry().items() if d.region == "secrets")
    assert sorted(SECRET_SAMPLES) == secrets
    for keep in (0, 4, 100):
        s = Scrubber(detectors=list(SECRET_DETECTORS), strategy=Mask(keep=keep, char="#"))
        for name, sample in SECRET_SAMPLES.items():
            text = f"x {sample} y"
            found = [m for m in s.scan(text) if m.valid]
            assert [m.name for m in found] == [name]
            m = found[0]
            assert s.clean(text) == text[: m.start] + "########" + text[m.end :]


def test_secret_with_non_ascii_letters_is_fixed_run() -> None:
    s = Scrubber(detectors=["secrets_assignment"], strategy="mask")
    assert s.clean("DB_PASSWORD=Núñez2024xyz") == "DB_PASSWORD=********"


class _KeyValueDetector(Detector):
    name = "_test_strategy_kv"
    token = "TEST_STRATEGY_KV"
    region = "intl"
    feasibility = "high"
    default_enabled = False
    value_group: ClassVar[str | None] = "_test_strategy_kv_value"
    pattern = re.compile(
        r"(?<![A-Za-z0-9_])SECRET=(?P<_test_strategy_kv_value>[a-z0-9]{4,32})(?=;)", re.ASCII
    )

    def validate(self, candidate: str) -> bool:
        return True

    def normalize(self, candidate: str) -> str:
        return candidate


class _SpanDetector(Detector):
    name = "_test_strategy_span"
    token = "TEST_STRATEGY_SPAN"
    region = "intl"
    feasibility = "high"
    default_enabled = False
    pattern = re.compile(r"\d{4};x", re.ASCII)

    def validate(self, candidate: str) -> bool:
        return True


@pytest.fixture()
def fragments() -> Iterator[list[str]]:
    register(_KeyValueDetector())
    register(_SpanDetector())
    try:
        yield [_KeyValueDetector.name, _SpanDetector.name]
    finally:
        _REGISTRY.pop(_KeyValueDetector.name, None)
        _REGISTRY.pop(_SpanDetector.name, None)


def test_value_group_fragments_are_fixed_runs(fragments: list[str]) -> None:
    s = Scrubber(detectors=fragments, strategy=Mask(keep=4))
    text = "SECRET=ab1234;x"
    names = [(m.name, m.value) for m in s.scan(text)]
    assert names == [(_KeyValueDetector.name, "ab"), (_SpanDetector.name, "1234;x")]
    # The span keeps its label over part of the value, so it is hidden whole too.
    assert s.clean(text) == "SECRET=****************"
    assert s.clean("SECRET=abcd5678;") == "SECRET=********;"
    assert s.clean("plain 1234;x") == "plain *234;x"


def test_mask_main_match_with_same_span_as_credential_value() -> None:
    s = Scrubber(detectors=["secrets_assignment", "intl_iban"], strategy="mask")
    text = "password=DE89370400440532013000"
    assert [m.name for m in s.scan(text)] == ["intl_iban"]
    assert s.clean(text) == "password=********"
    assert s.clean("iban DE89370400440532013000") == "iban ******************3000"


def test_mask_ignores_token_format_and_stable_tokens() -> None:
    s = Scrubber(strategy="mask", token_format="[{name}]", stable_tokens=True)
    assert s.clean(f"card {CARD}") == "card **** **** **** 1111"


# --- hash -------------------------------------------------------------------------------------


def _hex(canonical: str, key: bytes = KEY, length: int = 12) -> str:
    return hmac.new(key, canonical.encode(), hashlib.sha256).hexdigest()[:length]


def _digest(token: str) -> str:
    return token.rstrip("}]#>").rsplit("_", 1)[1]


def test_hash_is_hmac_sha256_of_canonical_text() -> None:
    out = Scrubber(strategy=Hash(key=KEY)).clean(f"DNI {DNI}")
    assert out == "DNI {{ES_DNI_" + _hex(DNI.lower()) + "}}"
    iban = Scrubber(strategy=Hash(key=KEY, length=20)).clean(IBAN_ES_SPACED)
    assert iban == "{{IBAN_" + _hex(IBAN_ES.lower(), length=20) + "}}"


@pytest.mark.parametrize(
    "value,canonical",
    [
        ("12.345.678-Z", "12345678z"),
        ("ES91 2100 0418 4502 0005 1332", "es9121000418450200051332"),
        ("\uff24\uff25\uff11\uff12", "de12"),  # fullwidth letters and digits, NFKC
        ("Stra\u00dfe-1", "strasse1"),  # casefold, not lower
        ("N\u00fa\u00f1ez", "n\u00fa\u00f1ez"),
        ("--- ...", "--- ..."),  # nothing alphanumeric: the casefolded text
    ],
)
def test_hash_canonical_form(value: str, canonical: str) -> None:
    assert _canonical(value) == canonical == _canonical(value, "compact")
    assert Hash(key=KEY)._digest(value) == _hex(canonical)


def test_hash_ignores_detector_normalize(monkeypatch: pytest.MonkeyPatch) -> None:
    before = Scrubber(strategy=Hash(key=KEY)).clean(DNI)
    dni = type(get_registry()["es_dni"])
    monkeypatch.setattr(dni, "normalize", lambda self, candidate: "changed")
    assert Scrubber(strategy=Hash(key=KEY)).clean(DNI) == before


def test_hash_same_key_same_token_across_scrubbers() -> None:
    a = Scrubber(strategy=Hash(key=KEY)).clean(f"x {DNI}")
    b = Scrubber(strategy=Hash(key=bytes(KEY)), regions=["es"]).clean(f"x {DNI}")
    assert a == b
    assert Scrubber(strategy=Hash(key=KEY)).clean(f"x {DNI}") == a
    assert Scrubber(strategy=Hash(key=KEY2)).clean(f"x {DNI}") != a


def test_hash_case_and_separator_variants_share_digest() -> None:
    h = Hash(key=KEY)
    assert h._digest("12.345.678-Z") == h._digest("12345678z") == h._digest(DNI)
    out = Scrubber(strategy=h).clean(f"{IBAN_ES_SPACED} / {IBAN_ES}")
    first, second = out.split(" / ")
    assert first == second == "{{IBAN_" + _hex(IBAN_ES.lower()) + "}}"


def test_hash_digest_survives_relabel_by_prefer() -> None:
    # de_vat normalizes to "129274202", intl_eu_vat to "DE129274202".
    reg = get_registry()
    assert reg["de_vat"].normalize("DE129274202") != reg["intl_eu_vat"].normalize("DE129274202")
    plain = Scrubber(strategy=Hash(key=KEY)).clean("VAT DE129274202")
    preferred = Scrubber(strategy=Hash(key=KEY), prefer=["intl_eu_vat"]).clean("DE129274202")
    assert plain.startswith("VAT {{DE_VAT_") and preferred.startswith("{{EU_VAT_")
    assert _digest(plain) == _digest(preferred)


def test_secret_assignment_tie_keeps_the_winner_form() -> None:
    # Documented exception: the value-group secret and the IBAN tie on an identical
    # span, and each label hashes in its own form.
    names = ["intl_iban", "secrets_assignment"]
    text = f"password={IBAN}"
    plain = Scrubber(detectors=names, strategy=Hash(key=KEY)).clean(text)
    preferred = Scrubber(
        detectors=names, strategy=Hash(key=KEY), prefer=["secrets_assignment"]
    ).clean(text)
    assert plain == "password={{IBAN_" + _hex(IBAN.lower()) + "}}"
    assert preferred == "password={{SECRETS_ASSIGNMENT_" + _hex(IBAN) + "}}"
    for prefer in ([], ["secrets_assignment"]):
        tm = TokenMap()
        s = Scrubber(detectors=names, strategy=Hash(key=KEY), prefer=prefer)
        assert restore(s.clean(text, token_map=tm), tm.to_map()) == text


# (detector a, its keyword or None, detector b, its keyword or None, sample, detectors)
RELABEL_PAIRS: list[tuple[str, str | None, str, str | None, str, list[str] | None]] = [
    ("de_vat", "ust id", "intl_eu_vat", None, "DE129274202", None),
    ("be_vat", "btw nummer", "intl_eu_vat", None, "BE0100000070", None),
    ("fr_tva", "tva", "intl_eu_vat", None, "FR23334175221", None),
    ("nl_btw", "btw nr", "intl_eu_vat", None, "NL000000024B01", None),
    ("se_orgnr", "orgnr", "se_personnummer", "personnummer", "640823-3234", None),
    (
        "se_personnummer",
        "personnummer",
        "us_phone",
        None,
        "640823-3234",
        ["se_personnummer", "us_phone"],
    ),
    ("be_phone", None, "nz_ird", None, "049-098-576", ["be_phone", "nz_ird"]),
    ("de_phone", None, "nz_ird", None, "049-098-576", ["de_phone", "nz_ird"]),
    ("it_phone", None, "nz_ird", None, "049-098-576", ["it_phone", "nz_ird"]),
]


def _hash_label(text: str, sample: str, **kwargs: Any) -> tuple[str, str]:
    s = Scrubber(strategy=Hash(key=KEY), **kwargs)
    names = [m.name for m in s.scan(text) if m.valid and m.value == sample]
    out = s.clean(text)
    token = out[out.index("{{") : out.index("}}") + 2]
    return names[0], _digest(token)


@pytest.mark.parametrize("a,kw_a,b,kw_b,sample,dets", RELABEL_PAIRS)
def test_listed_pairs_keep_digest_under_relabel(
    a: str, kw_a: str | None, b: str, kw_b: str | None, sample: str, dets: list[str] | None
) -> None:
    by_prefer = {
        name: _hash_label(f"x {sample} y", sample, detectors=dets, prefer=[name]) for name in (a, b)
    }
    assert {name: label for name, (label, _) in by_prefer.items()} == {a: a, b: b}
    digests = {d for _, d in by_prefer.values()}
    # A keyword written before the value outranks prefer.
    for name, kw, other in ((a, kw_a, b), (b, kw_b, a)):
        if kw is None:
            continue
        label, d = _hash_label(f"{kw} {sample}", sample, detectors=dets, prefer=[other])
        assert label == name
        digests.add(d)
    assert len(digests) == 1
    assert digests == {_hex(_canonical(sample))}


def test_every_documented_collision_keeps_its_digest() -> None:
    collisions = _collisions_script()
    reg = get_registry()
    dets = [d for d in reg.values() if d.default_enabled and d.value_group is None]
    pairs = collisions.collisions()
    covered: set[tuple[str, str]] = set()
    for sample in sorted(collisions.samples()):
        accepting = sorted(d.name for d in dets if collisions._accepts(d, sample))
        if len(accepting) < 2:
            continue
        digests = set()
        for name in accepting:
            label, d = _hash_label(sample, sample, prefer=[name])
            assert label == name, (sample, name)
            digests.add(d)
        form = _digest_form(reg[accepting[0]])
        assert digests == {_hex(_canonical(sample, form))}, sample
        covered.update((x, y) for i, x in enumerate(accepting) for y in accepting[i + 1 :])
    assert set(pairs) <= covered


def test_documented_collision_pairs_share_a_digest_form() -> None:
    # A relabel keeps the digest only when both labels hash the same form.
    reg = get_registry()
    rows = re.findall(
        r"^\| `(\w+)` \| `(\w+)` \| \d+ \|$",
        (Path(__file__).resolve().parent.parent / "docs" / "collisions.md").read_text(
            encoding="utf-8"
        ),
        re.MULTILINE,
    )
    assert len(rows) > 40
    assert set(rows) == set(_collisions_script().collisions())
    for a, b in rows:
        assert _digest_form(reg[a]) == _digest_form(reg[b]), (a, b)


def test_digest_forms_by_detector_class() -> None:
    reg = get_registry()
    forms = {name: _digest_form(d) for name, d in reg.items()}
    assert {n for n, f in forms.items() if f == "text"} == {"intl_email", "intl_ipv4", "intl_ipv6"}
    assert {n for n, f in forms.items() if f == "exact"} == {
        n for n, d in reg.items() if d.region == "secrets"
    }
    assert forms["es_dni"] == forms["intl_iban"] == forms["us_phone"] == "compact"


@pytest.mark.parametrize(
    "first,second",
    [
        ("ab@cd.example.com", "abc@d.example.com"),
        ("ana.ruiz@example.com", "anaruiz@example.com"),
        ("1.11.1.1", "11.1.1.1"),
        ("2001:db8::12:3", "2001:db8:1::23"),
        ("https://bob:pw1@host/x", "https://bo:bpw1@host/x"),
        ("DB_PASSWORD=Hunter22x", "DB_PASSWORD=hunter22x"),
    ],
)
def test_distinct_values_get_distinct_pseudonyms(first: str, second: str) -> None:
    dets = ["intl_email", "intl_ipv4", "intl_ipv6", *SECRET_DETECTORS]
    tm = TokenMap()
    text = f"one {first} two {second} end"
    out = Scrubber(detectors=dets, strategy=Hash(key=KEY), token_map=tm).clean(text)
    tokens = re.findall(r"\{\{[A-Za-z0-9_]+\}\}", out)
    assert len(tokens) == 2 and tokens[0] != tokens[1]
    assert restore(out, tm.to_map()) == text


def test_email_case_variants_share_a_digest() -> None:
    s = Scrubber(detectors=["intl_email"], strategy=Hash(key=KEY))
    a, b = s.clean("Ana.Ruiz@Example.com ana.ruiz@example.com").split()
    assert a == b == "{{EMAIL_" + _hex("ana.ruiz@example.com") + "}}"


def test_secrets_differing_in_case_get_different_digests() -> None:
    h = Hash(key=KEY)
    assert h._digest("Hunter22x", "exact") != h._digest("hunter22x", "exact")
    assert h._digest("Hunter22x", "exact") == _hex("Hunter22x")
    token = "ghp_" + ALNUM36
    s = Scrubber(detectors=list(SECRET_DETECTORS), strategy=Hash(key=KEY))
    upper = s.clean(f"x {token}")
    lower = s.clean(f"x {token[:4] + token[4:].lower()}")
    assert upper.startswith("x {{SECRETS_GITHUB_TOKEN_") and lower.startswith(
        "x {{SECRETS_GITHUB_TOKEN_"
    )
    assert upper != lower
    assert upper == "x {{SECRETS_GITHUB_TOKEN_" + _hex(token) + "}}"


def test_keyed_json_secret_is_hashed_exactly() -> None:
    s = Scrubber(detectors=["secrets_assignment"], strategy=Hash(key=KEY))
    out = s.clean_json({"password": "Hunter22x", "api_key": "hunter22x"})
    assert out["password"] == "{{SECRETS_ASSIGNMENT_" + _hex("Hunter22x") + "}}"
    assert out["password"] != out["api_key"]


def test_value_group_fragments_are_hashed_exactly(fragments: list[str]) -> None:
    s = Scrubber(detectors=fragments, strategy=Hash(key=KEY))
    assert s.clean("SECRET=ab1234;x").startswith("SECRET={{TEST_STRATEGY_KV_" + _hex("ab") + "}}")


def _collisions_script() -> Any:
    import importlib.util
    from pathlib import Path

    path = Path(__file__).resolve().parent.parent / "scripts" / "collisions.py"
    spec = importlib.util.spec_from_file_location("_collisions_for_hash", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_hash_uses_token_format_and_ignores_stable_tokens() -> None:
    out = Scrubber(strategy=Hash(key=KEY), token_format="[{name}]").clean(DNI)
    assert out == f"[ES_DNI_{_hex(DNI.lower())}]"
    stable = Scrubber(strategy=Hash(key=KEY), stable_tokens=True).clean(f"{DNI} {DNI2}")
    assert stable == Scrubber(strategy=Hash(key=KEY)).clean(f"{DNI} {DNI2}")


@pytest.mark.parametrize(
    "key,length,exc",
    [
        (b"x" * 15, 12, ValueError),
        (b"", 12, ValueError),
        (bytearray(b"x" * 16), 12, TypeError),
        ("a-string-key-of-20", 12, TypeError),
        (None, 12, TypeError),
        (KEY, 11, ValueError),
        (KEY, 65, ValueError),
        (KEY, 0, ValueError),
        (KEY, 12.0, ValueError),
        (KEY, True, ValueError),
    ],
)
def test_hash_bad_arguments(key: Any, length: Any, exc: type[Exception]) -> None:
    with pytest.raises(exc) as info:
        Hash(key=key, length=length)
    if isinstance(key, (bytes, bytearray, str)) and key:
        shown = key.decode() if isinstance(key, (bytes, bytearray)) else key
        assert shown not in str(info.value)


@pytest.mark.parametrize("length", [12, 40, 64])
def test_hash_length_bounds(length: int) -> None:
    out = Scrubber(strategy=Hash(key=KEY, length=length)).clean(DNI)
    assert out == "{{ES_DNI_" + _hex(DNI.lower(), length=length) + "}}"


def test_hash_key_never_shown() -> None:
    h = Hash(key=KEY)
    assert "piigex-test-key" not in repr(h)
    assert "piigex-test-key" not in str(h)
    assert repr(h) == "Hash(length=12)"
    tm = TokenMap()
    Scrubber(strategy=h, token_map=tm).clean(f"{DNI} {IBAN}")
    dumped = json.dumps(tm.to_map())
    assert "piigex-test-key" not in dumped and KEY.hex() not in dumped
    assert "piigex-test-key" not in repr(Scrubber(strategy=h).__dict__.get("_hash"))


def test_hash_is_frozen_and_comparable() -> None:
    h = Hash(key=KEY)
    assert h == Hash(key=KEY) and h != Hash(key=KEY2)
    with pytest.raises(AttributeError):
        h.length = 20  # type: ignore[misc]


def test_forced_digest_collision_names_detector_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Hash, "_digest", lambda self, value, form="compact": "0" * 12)
    tm = TokenMap()
    s = Scrubber(strategy=Hash(key=KEY), token_map=tm)
    with pytest.raises(ValueError) as info:
        s.clean(f"{DNI} and {DNI2}")
    msg = str(info.value)
    assert "es_dni" in msg
    for secret in (DNI, DNI2, DNI.lower(), DNI2.lower(), "12345678", "87654321", "piigex-test"):
        assert secret not in msg
    # The same value twice is no collision.
    tm2 = TokenMap()
    assert Scrubber(strategy=Hash(key=KEY), token_map=tm2).clean(f"{DNI} {DNI}") == (
        "{{ES_DNI_000000000000}} {{ES_DNI_000000000000}}"
    )


def test_forced_collision_across_detectors_names_both(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Hash, "_digest", lambda self, value, form="compact": "0" * 12)
    tm = TokenMap()
    s = Scrubber(strategy=Hash(key=KEY), token_map=tm, token_format="[{name}]")
    tm._record("[ES_DNI_000000000000]", "other_det", "x", "x")
    with pytest.raises(ValueError, match="'other_det' and 'es_dni'"):
        s.clean(DNI)


class _FooA(Detector):
    name = "_test_foo_a"
    token = "TEST_FOO"
    region = "intl"
    feasibility = "high"
    default_enabled = False
    pattern = re.compile(r"\bFOOA\d\b", re.ASCII)

    def validate(self, candidate: str) -> bool:
        return True


class _FooB(_FooA):
    name = "_test_foo_b"
    pattern = re.compile(r"\bFOOB\d\b", re.ASCII)


def test_counter_collision_from_shared_token_name() -> None:
    register(_FooA())
    register(_FooB())
    try:
        s = Scrubber(detectors=[_FooA.name, _FooB.name], stable_tokens=True)
        with pytest.raises(ValueError, match="_test_foo_a' and '_test_foo_b"):
            s.clean("FOOA1 FOOB2")
    finally:
        _REGISTRY.pop(_FooA.name, None)
        _REGISTRY.pop(_FooB.name, None)


# --- callable ---------------------------------------------------------------------------------


def test_callable_receives_match_and_result_is_inserted() -> None:
    seen: list[Match] = []

    def tag(m: Match) -> str:
        seen.append(m)
        return f"<{m.name}:{len(m.value)}>"

    out = Scrubber(strategy=tag).clean(f"DNI {DNI} IBAN {IBAN}")
    assert out == "DNI <es_dni:9> IBAN <intl_iban:22>"
    assert all(isinstance(m, Match) for m in seen)
    assert [(m.value, m.start, m.valid) for m in seen] == [(DNI, 4, True), (IBAN, 19, True)]


def test_callable_output_is_inserted_as_is() -> None:
    out = Scrubber(strategy=lambda m: "{{NOT_A_TOKEN_1}}").clean(f"x {DNI}")
    assert out == "x {{NOT_A_TOKEN_1}}"


def test_callable_receives_value_group_fragments(fragments: list[str]) -> None:
    got: list[tuple[str, str]] = []

    def keep(m: Match) -> str:
        got.append((m.name, m.value))
        return "#"

    assert Scrubber(detectors=fragments, strategy=keep).clean("SECRET=ab1234;x") == "SECRET=##"
    assert got == [(_KeyValueDetector.name, "ab"), (_SpanDetector.name, "1234;x")]


@pytest.mark.parametrize("ret", [None, 5, b"bytes", ["x"]])
def test_callable_non_str_raises_type_error(ret: Any) -> None:
    s = Scrubber(strategy=lambda m: ret)
    with pytest.raises(TypeError, match="must return str"):
        s.clean(f"x {DNI}")


def test_callable_exception_propagates() -> None:
    class Boom(RuntimeError):
        pass

    def boom(m: Match) -> str:
        raise Boom("no")

    with pytest.raises(Boom):
        Scrubber(strategy=boom).clean(f"x {DNI}")


def test_callable_class_instance_is_accepted() -> None:
    class Tagger:
        def __call__(self, m: Match) -> str:
            return "[x]"

    assert Scrubber(strategy=Tagger()).clean(f"a {DNI}") == "a [x]"


def test_scan_ignores_strategy() -> None:
    text = f"DNI {DNI} IBAN {IBAN}"
    expected = Scrubber().scan(text)
    for strategy in ("mask", Hash(key=KEY), _upper):
        assert Scrubber(strategy=strategy).scan(text) == expected
        assert Scrubber(strategy=strategy).scan_json({"a": text}) == Scrubber().scan_json(
            {"a": text}
        )


# --- token map selection ----------------------------------------------------------------------


def test_stable_tokens_map_selection() -> None:
    persistent = TokenMap()
    s = Scrubber(stable_tokens=True, token_map=persistent)
    assert s.clean(DNI2) == "{{ES_DNI_1}}"
    assert s.clean(f"{DNI} {DNI2}") == "{{ES_DNI_2}} {{ES_DNI_1}}"
    call = TokenMap()
    assert s.clean(DNI, token_map=call) == "{{ES_DNI_1}}"
    assert list(call.to_map()["tokens"]) == ["{{ES_DNI_1}}"]
    fresh = Scrubber(stable_tokens=True)
    assert fresh.clean(DNI2) == "{{ES_DNI_1}}"
    assert fresh.clean(DNI) == "{{ES_DNI_1}}"


def test_empty_token_map_argument_is_used() -> None:
    persistent = TokenMap()
    s = Scrubber(stable_tokens=True, token_map=persistent)
    empty = TokenMap()
    s.clean(DNI, token_map=empty)
    assert empty.to_map()["tokens"] and not persistent.to_map()["tokens"]
    assert bool(empty) is True
    assert not hasattr(TokenMap, "__len__") and not hasattr(TokenMap, "__bool__")


def test_hash_records_only_into_a_given_map() -> None:
    persistent = TokenMap()
    s = Scrubber(strategy=Hash(key=KEY), token_map=persistent)
    out = s.clean(DNI)
    assert list(persistent.to_map()["tokens"]) == [out]
    call = TokenMap()
    assert s.clean(DNI2, token_map=call) == Scrubber(strategy=Hash(key=KEY)).clean(DNI2)
    assert len(call.to_map()["tokens"]) == 1 and len(persistent.to_map()["tokens"]) == 1
    bare = Scrubber(strategy=Hash(key=KEY))
    assert bare.clean(DNI) == out
    assert bare._token_map(None) is None


def test_token_map_without_stable_tokens_raises() -> None:
    with pytest.raises(ValueError, match="token_map needs stable_tokens=True"):
        Scrubber().clean(DNI, token_map=TokenMap())
    with pytest.raises(ValueError, match="token_map needs stable_tokens=True"):
        Scrubber(token_map=TokenMap())
    with pytest.raises(ValueError, match="token_map needs stable_tokens=True"):
        Scrubber().clean_json({"a": DNI}, token_map=TokenMap())


@pytest.mark.parametrize("strategy", ["mask", Mask(keep=1), _upper])
def test_token_map_with_mask_or_callable_raises(strategy: Any) -> None:
    with pytest.raises(ValueError, match="token_map does not apply"):
        Scrubber(strategy=strategy, stable_tokens=True, token_map=TokenMap())
    s = Scrubber(strategy=strategy, stable_tokens=True)
    with pytest.raises(ValueError, match="token_map does not apply"):
        s.clean(DNI, token_map=TokenMap())
    with pytest.raises(ValueError, match="token_map does not apply"):
        s.clean_json([DNI], token_map=TokenMap())


def test_to_map_format_and_reset() -> None:
    tm = TokenMap()
    Scrubber(stable_tokens=True).clean(f"{DNI} {IBAN_ES_SPACED} {IBAN_ES}", token_map=tm)
    assert tm.to_map() == {
        "piigex_map": 1,
        "piigex_version": piigex.__version__,
        "warning": MAP_WARNING,
        "tokens": {
            "{{ES_DNI_1}}": {"kind": "es_dni", "value": DNI},
            "{{IBAN_1}}": {"kind": "intl_iban", "value": IBAN_ES_SPACED},
        },
    }
    tm.reset()
    assert tm.to_map()["tokens"] == {}
    assert tm.get("es_dni", "x") == 1


# --- clean_json -------------------------------------------------------------------------------


def test_clean_json_one_token_map_per_call() -> None:
    s = Scrubber(stable_tokens=True)
    out = s.clean_json({"a": f"DNI {DNI}", "b": [f"DNI {DNI2}", (DNI,)]})
    assert out == {"a": "DNI {{ES_DNI_1}}", "b": ["DNI {{ES_DNI_2}}", ("{{ES_DNI_1}}",)]}
    # The next call starts again.
    assert s.clean_json({"c": DNI2}) == {"c": "{{ES_DNI_1}}"}


def test_clean_json_keyed_secrets_share_the_call_map() -> None:
    s = Scrubber(detectors=["secrets_assignment"], stable_tokens=True)
    out = s.clean_json({"password": "hunter22xx", "api_key": "other-secret-1", "pin": 123456})
    assert out == {
        "password": "{{SECRETS_ASSIGNMENT_1}}",
        "api_key": "{{SECRETS_ASSIGNMENT_2}}",
        "pin": "{{SECRETS_ASSIGNMENT_3}}",
    }


def test_clean_json_token_map_round_trip() -> None:
    obj = {"user": {"dni": DNI, "note": f"IBAN {IBAN} and {DNI}"}, "list": [DNI2, 7]}
    tm = TokenMap()
    out = Scrubber(stable_tokens=True).clean_json(obj, token_map=tm)
    assert out["user"]["dni"] == "{{ES_DNI_1}}" and out["list"] == ["{{ES_DNI_2}}", 7]
    assert json.loads(restore(json.dumps(out), tm.to_map())) == obj


def test_clean_json_mask_strings_and_keyed_secrets() -> None:
    s = Scrubber(detectors=["secrets_assignment", "intl_credit_card"], strategy="mask")
    out = s.clean_json(
        {"card": f"card {CARD}", "password": "hunter22hunter22", "pin": 1234, "n": 5}
    )
    assert out == {
        "card": "card **** **** **** 1111",
        "password": "********",
        "pin": "********",
        "n": 5,
    }
    assert s.clean_json({"secrets": ["abcd1234", "x"]}) == {"secrets": ["********", "x"]}


def test_clean_json_hash_and_callable() -> None:
    tm = TokenMap()
    s = Scrubber(detectors=["secrets_assignment", "es_dni"], strategy=Hash(key=KEY))
    out = s.clean_json({"password": "hunter22hunter22", "dni": DNI}, token_map=tm)
    assert out["dni"] == "{{ES_DNI_" + _hex(DNI.lower()) + "}}"
    assert out["password"].startswith("{{SECRETS_ASSIGNMENT_")
    assert TOKEN_RE.fullmatch(out["password"]) is None
    assert json.loads(restore(json.dumps(out), tm.to_map())) == {
        "password": "hunter22hunter22",
        "dni": DNI,
    }
    c = Scrubber(detectors=["secrets_assignment"], strategy=lambda m: f"<{m.name}>")
    assert c.clean_json({"password": "hunter22hunter22"}) == {"password": "<secrets_assignment>"}


def test_integer_secret_restores_as_string() -> None:
    tm = TokenMap()
    s = Scrubber(detectors=["secrets_assignment"], stable_tokens=True)
    out = s.clean_json({"pin": 123456}, token_map=tm)
    assert json.loads(restore(json.dumps(out), tm.to_map())) == {"pin": "123456"}


# --- restore ----------------------------------------------------------------------------------


TEXT = f"Ana Ruiz paid {IBAN} with card {CARD}; DNI {DNI}, mail {EMAIL}.\nDNI again {DNI}."


@pytest.mark.parametrize(
    "make",
    [
        lambda tm: Scrubber(stable_tokens=True, token_map=tm),
        lambda tm: Scrubber(strategy=Hash(key=KEY), token_map=tm),
        lambda tm: Scrubber(stable_tokens=True, token_map=tm, token_format="[{name}]"),
        lambda tm: Scrubber(stable_tokens=True, token_map=tm, token_format="<<{name}>>"),
        lambda tm: Scrubber(
            strategy=Hash(key=KEY, length=64), token_map=tm, token_format="#{name}#"
        ),
    ],
)
def test_round_trip(make: Callable[[TokenMap], Scrubber]) -> None:
    tm = TokenMap()
    out = make(tm).clean(TEXT)
    for value in (IBAN, CARD, DNI, EMAIL):
        assert value not in out
    back = restore(out, tm.to_map())
    assert back == TEXT
    assert (back.restored, back.unknown) == (5, 0)


def test_round_trip_two_raw_forms_restore_first() -> None:
    tm = TokenMap()
    text = f"first {IBAN_ES_SPACED} then {IBAN_ES}"
    out = Scrubber(stable_tokens=True, token_map=tm).clean(text)
    assert out == "first {{IBAN_1}} then {{IBAN_1}}"
    assert restore(out, tm.to_map()) == f"first {IBAN_ES_SPACED} then {IBAN_ES_SPACED}"


@pytest.mark.parametrize(
    "token_format",
    [
        "{{{name}}}",
        "[{name}]",
        "<<{name}>>",
        "-{name}-",
        "[{name}|{name}]",
        "(.{name}.0*)",
        " {name} ",
    ],
)
def test_token_literals_in_the_input_keep_their_numbers(token_format: str) -> None:
    def tok(name: str) -> str:
        return token_format.replace("{name}", name)

    tm = TokenMap()
    s = Scrubber(stable_tokens=True, token_format=token_format, token_map=tm)
    # Side by side, so one literal may end with the character the next one starts with.
    text = f"see {tok('ES_DNI_1')}{tok('ES_DNI_3')} and {tok('IBAN_2')}: {DNI}, {DNI2}, {IBAN}."
    out = s.clean(text)
    assert out == (
        text.replace(DNI, tok("ES_DNI_2"))
        .replace(DNI2, tok("ES_DNI_4"))
        .replace(IBAN, tok("IBAN_1"))
    )
    assert restore(out, tm.to_map()) == text


def test_adjacent_token_literals_share_a_delimiter() -> None:
    tm = TokenMap()
    text = f"-ES_DNI_1-ES_DNI_2- {DNI}"
    out = Scrubber(stable_tokens=True, token_format="-{name}-", token_map=tm).clean(text)
    assert out == "-ES_DNI_1-ES_DNI_2- -ES_DNI_3-"
    assert restore(out, tm.to_map()) == text


def test_token_literal_without_a_shared_map() -> None:
    s = Scrubber(stable_tokens=True)
    assert s.clean(f"{{{{ES_DNI_1}}}} {DNI}") == "{{ES_DNI_1}} {{ES_DNI_2}}"
    # Each call has a map of its own.
    assert s.clean(DNI) == "{{ES_DNI_1}}"
    # Without a map the format may put a digit right after the name.
    s = Scrubber(stable_tokens=True, token_format="<{name}0>")
    assert s.clean(f"<ES_DNI_10> {DNI}") == "<ES_DNI_10> <ES_DNI_20>"


def test_token_literals_anywhere_in_a_json_object_are_reserved() -> None:
    tm = TokenMap()
    obj = {
        "a": DNI,
        "{{ES_DNI_1}}": 1,
        "b": [("{{ES_DNI_2}}", None), {"c": f"{DNI2} {{{{IBAN_1}}}}"}],
        3: IBAN,
    }
    out = Scrubber(stable_tokens=True, token_map=tm).clean_json(obj)
    assert out == {
        "a": "{{ES_DNI_3}}",
        "{{ES_DNI_1}}": 1,
        "b": [("{{ES_DNI_2}}", None), {"c": "{{ES_DNI_4}} {{IBAN_1}}"}],
        3: "{{IBAN_2}}",
    }
    assert set(tm.to_map()["tokens"]) == {"{{ES_DNI_3}}", "{{ES_DNI_4}}", "{{IBAN_2}}"}


def test_token_literals_stay_reserved_across_calls() -> None:
    # The first scrubber has no IBAN detector, but the map it fills is shared.
    tm = TokenMap()
    first = f"{{{{ES_DNI_2}}}} {{{{IBAN_1}}}} {DNI}"
    second = f"{DNI2} {IBAN}"
    out1 = Scrubber(detectors=["es_dni"], stable_tokens=True, token_map=tm).clean(first)
    out2 = Scrubber(stable_tokens=True, token_map=tm).clean(second)
    assert out1 == "{{ES_DNI_2}} {{IBAN_1}} {{ES_DNI_1}}"
    assert out2 == "{{ES_DNI_3}} {{IBAN_2}}"
    assert restore(out1, tm.to_map()) == first and restore(out2, tm.to_map()) == second
    tm.reset()
    assert Scrubber(stable_tokens=True, token_map=tm).clean(f"{DNI} {DNI2}") == (
        "{{ES_DNI_1}} {{ES_DNI_2}}"
    )


def test_scrubbed_text_goes_through_the_same_map_again() -> None:
    tm = TokenMap()
    s = Scrubber(stable_tokens=True, token_map=tm)
    out = s.clean(f"{DNI} {IBAN}")
    again = s.clean(f"{out} {DNI} {DNI2}")
    assert again == "{{ES_DNI_1}} {{IBAN_1}} {{ES_DNI_1}} {{ES_DNI_2}}"
    assert restore(again, tm.to_map()) == f"{DNI} {IBAN} {DNI} {DNI2}"


def test_other_token_shaped_text_changes_no_number() -> None:
    tm = TokenMap()
    s = Scrubber(stable_tokens=True, token_map=tm)
    text = (
        f"{{{{ES_DNI}}}} {{{{ES_DNI_01}}}} {{{{ES_DNI_0}}}} {{{{ES_DNI_1}} {{{{es_dni_1}}}} "
        f"[ES_DNI_1] {{{{NAME_1}}}} {{{{user}}}} {{{{ES_DNI_{'9' * 6000}}}}} {DNI}"
    )
    out = s.clean(text)
    assert out == text.replace(DNI, "{{ES_DNI_1}}")
    assert restore(out, tm.to_map()) == text


def test_token_format_without_a_name_still_works() -> None:
    s = Scrubber(stable_tokens=True, token_format="[gone]")
    assert s.clean(f"[gone] {DNI}") == "[gone] [gone]"


def test_plain_map_has_no_aliases_or_source_encoding() -> None:
    tm = TokenMap()
    Scrubber(stable_tokens=True, token_map=tm).clean(TEXT)
    m = tm.to_map()
    assert set(m) == {"piigex_map", "piigex_version", "warning", "tokens"}
    assert all(set(e) == {"kind", "value"} for e in m["tokens"].values())


def test_restore_counts_unknown_on_input_only() -> None:
    m = {"piigex_map": 1, "tokens": {"{{ES_DNI_1}}": {"kind": "es_dni", "value": "{{IBAN_1}}"}}}
    back = restore("{{ES_DNI_1}} {{IBAN_2}} {{lower_1}} {{ES_DNI_x}}", m)
    assert back == "{{IBAN_1}} {{IBAN_2}} {{lower_1}} {{ES_DNI_x}}"
    assert (back.restored, back.unknown) == (1, 1)


def test_restore_literal_keys_longest_first() -> None:
    m = {
        "piigex_map": 1,
        "tokens": {
            "<<A_1>>": {"kind": "k", "value": "short"},
            "<<A_1>>>": {"kind": "k", "value": "long"},
            "[A_1]": {"kind": "k", "value": "sq"},
            "{{B_1}}": {"kind": "k", "value": "brace"},
            "{{b_3fa9}}": {"kind": "k", "value": "hashy"},
            "": {"kind": "k", "value": "EMPTY"},
        },
    }
    back = restore("<<A_1>>> <<A_1>> [A_1] [A_2] {{B_1}} {{b_3fa9}} {{C_1}}", m)
    assert back == "long short sq [A_2] brace hashy {{C_1}}"
    assert (back.restored, back.unknown) == (5, 1)


def test_restore_many_literal_keys() -> None:
    tokens = {f"[ES_DNI_{i}]": {"kind": "es_dni", "value": f"v{i}"} for i in range(1, 5001)}
    text = " ".join(f"[ES_DNI_{i}]" for i in range(5000, 0, -1))
    back = restore(text, {"piigex_map": 1, "tokens": tokens})
    assert back == " ".join(f"v{i}" for i in range(5000, 0, -1))
    assert back.restored == 5000


def test_restore_deep_literal_keys_fall_back() -> None:
    tokens = {"[" + "x" * k + "]": {"kind": "k", "value": str(k)} for k in range(1, 1100)}
    back = restore("[xxx] [" + "x" * 1050 + "]", {"piigex_map": 1, "tokens": tokens})
    assert back == "3 1050"


def _old_restore(text: str, token_map: dict[str, Any]) -> tuple[str, int, int]:
    # The restore before this change: the same map parsing, TOKEN_RE and a dict lookup.
    if not isinstance(token_map, dict) or token_map.get("piigex_map") != 1:
        raise ValueError("not a piigex map")
    tokens = token_map.get("tokens")
    if not isinstance(tokens, dict):
        raise ValueError("not a piigex map")
    values: dict[str, str] = {}
    for tok, entry in tokens.items():
        value = entry.get("value") if isinstance(entry, dict) else None
        if not isinstance(tok, str) or not isinstance(value, str):
            raise ValueError("not a piigex map")
        values[tok] = value
    restored = 0
    unknown = 0

    def put_back(m: re.Match[str]) -> str:
        nonlocal restored, unknown
        value = values.get(m.group())
        if value is None:
            unknown += 1
            return m.group()
        restored += 1
        return value

    return TOKEN_RE.sub(put_back, text), restored, unknown


def _cpu(fn: Callable[[], object]) -> float:
    runs = 0
    start = time.thread_time()
    while True:
        fn()
        runs += 1
        spent = time.thread_time() - start
        if spent >= 0.1 and runs >= 2:
            return spent / runs


def test_restore_speed_with_large_map() -> None:
    n = 50_000
    tokens = {f"{{{{ES_DNI_{i}}}}}": {"kind": "es_dni", "value": f"{i:08d}Z"} for i in range(n)}
    m = {"piigex_map": 1, "warning": MAP_WARNING, "tokens": tokens}
    line = "Ana Ruiz wrote about {{ES_DNI_%d}} and {{IBAN_%d}} on workbox.\n"
    parts: list[str] = []
    size = 0
    i = 0
    while size < 5_000_000:
        s = line % (i % n, i)
        parts.append(s)
        size += len(s)
        i += 1
    text = "".join(parts)
    back = restore(text, m)
    assert (back, back.restored, back.unknown) == _old_restore(text, m)
    # Alternate the two, so a slow spell of the machine hits both alike.
    new: list[float] = []
    old: list[float] = []
    for _ in range(3):
        old.append(_cpu(lambda: _old_restore(text, m)))
        new.append(_cpu(lambda: restore(text, m)))
    assert min(new) <= 3 * min(old), (new, old)


def test_restore_is_one_object_everywhere() -> None:
    from piigex.transcript import redactor, registry

    assert piigex.restore is restore is redactor.restore
    assert redactor.RestoredText is piigex._valuemap.RestoredText
    assert registry.TOKEN_RE is TOKEN_RE and registry.MAP_WARNING is MAP_WARNING
    assert callable(piigex.restore)


def test_import_piigex_stays_light() -> None:
    code = (
        "import sys, piigex\n"
        "print(sorted(m for m in ('hashlib', 'hmac') if m in sys.modules), "
        "any(m.startswith('piigex.transcript') for m in sys.modules))"
    )
    out = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True, timeout=120
    )
    assert out.stdout.strip() == "[] False"


@pytest.mark.parametrize(
    "fmt", ["{name}", "x{name}x", "_{name}_", "[{name}", "{name}]", "[REDACTED]"]
)
def test_map_needs_delimited_token_format(fmt: str) -> None:
    with pytest.raises(ValueError, match="token_format"):
        Scrubber(stable_tokens=True, token_format=fmt, token_map=TokenMap())
    with pytest.raises(ValueError, match="token_format"):
        Scrubber(strategy=Hash(key=KEY), token_format=fmt, token_map=TokenMap())
    s = Scrubber(stable_tokens=True, token_format=fmt)
    with pytest.raises(ValueError, match="token_format"):
        s.clean(DNI, token_map=TokenMap())
    with pytest.raises(ValueError, match="token_format"):
        s.clean_json({"a": DNI}, token_map=TokenMap())
    # Without a map the format is used as before.
    assert s.clean(f"a {DNI}") == "a " + fmt.replace("{name}", "ES_DNI_1")


@pytest.mark.parametrize("fmt", ["[{name}]", "<{name}>", "{{{name}}}", "x-{name}-x", "#{name}#"])
def test_delimited_token_formats_accepted_with_map(fmt: str) -> None:
    tm = TokenMap()
    out = Scrubber(stable_tokens=True, token_format=fmt, token_map=tm).clean(f"a {DNI}")
    assert restore(out, tm.to_map()) == f"a {DNI}"


def test_strategy_alias_is_not_exported() -> None:
    from piigex.core import Strategy

    assert Strategy is not None
    assert not hasattr(piigex, "Strategy") and "Strategy" not in piigex.__all__
