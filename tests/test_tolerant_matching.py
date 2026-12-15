"""Separator and Unicode tolerant matching (docs/specs/tolerant-matching.md).

All identifiers are published samples or the helpers' outputs from test_es.py, and
all names are fictional.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import re
import sys
import unicodedata
from typing import Any

import pytest
from _redos_harness import Config, _check_growth, repeat
from test_es import _nie
from test_prefilter import TEXTS

from piigex import Scrubber, TokenMap, clean, restore, scan
from piigex.cli import main
from piigex.detectors import _REGISTRY, register
from piigex.detectors.base import Detector
from piigex.presets import SECRET_DETECTORS
from piigex.strategies import Hash, Mask
from piigex.transcript import capture
from piigex.transcript.capture import SelfIdentity

IBAN_GROUPS = ["ES91", "2100", "0418", "4502", "0005", "1332"]
NIE = _nie("X", "1234567")
NIE_DASHED = f"{NIE[0]}-{NIE[1:8]}-{NIE[8]}"
CARD = "4111111111111111"
FULLWIDTH = "".join(chr(0xFF10 + int(d)) for d in CARD)
ARABIC = "".join(chr(0x0660 + int(d)) for d in CARD)
NFD = unicodedata.normalize("NFD", "núñez@example.com")


def _iban(sep: str) -> str:
    return sep.join(IBAN_GROUPS)


CLEAN_CASES: list[tuple[str, str]] = [
    ("IBAN ES91-2100-0418-4502-0005-1332 ok", "IBAN {{IBAN}} ok"),
    ("IBAN ES91.2100.0418.4502.0005.1332 ok", "IBAN {{IBAN}} ok"),
    ("IBAN es91 2100 0418 4502 0005 1332 ok", "IBAN {{IBAN}} ok"),
    (f"IBAN {_iban(chr(0xA0))} ok", "IBAN {{IBAN}} ok"),
    (f"IBAN {_iban(chr(0x202F))} ok", "IBAN {{IBAN}} ok"),
    ("IBAN ES91 2100 0418\n4502 0005 1332 ok", "IBAN {{IBAN}} ok"),
    ("IBAN ES91 2100 0418\r\n4502 0005 1332 ok", "IBAN {{IBAN}} ok"),
    ("IBAN ES91 2100 0418\r4502 0005 1332 ok", "IBAN {{IBAN}} ok"),
    ("IBAN ES91 2100\n0418 4502\n0005 1332 ok", "IBAN ES91 2100\n0418 4502\n0005 1332 ok"),
    ("IBAN ES9121000418\u200b450200051332 ok", "IBAN {{IBAN}} ok"),
    ("IBAN ES91 2100 0418 4502 0005 1332 AND more", "IBAN {{IBAN}} AND more"),
    ("IBAN ES91 2100 0418 4502 0005 1332\n2024 total", "IBAN {{IBAN}}\n2024 total"),
    (
        "IBAN ES91 2100 0418 4502 0005 1332\nDE89 3704 0044 0532 0130 00 ok",
        "IBAN {{IBAN}}\n{{IBAN}} ok",
    ),
    ("IBAN\xa0ES91 2100 0418 4502 0005 1332\xa0ok", "IBAN\xa0{{IBAN}}\xa0ok"),
    ("DNI 12345678-Z ok", "DNI {{ES_DNI}} ok"),
    ("DNI 12.345.678-Z ok", "DNI {{ES_DNI}} ok"),
    ("DNI 12345678 Z ok", "DNI {{ES_DNI}} ok"),
    ("DNI 12345678z ok", "DNI {{ES_DNI}} ok"),
    ("DNI x\u200b12345678Z ok", "DNI x\u200b{{ES_DNI}} ok"),
    ("DNI 12345678 z", "DNI 12345678 z"),
    ("20261210 y 3", "20261210 y 3"),
    ("RUT 12.345.670-K ok", "RUT {{CL_RUT}} ok"),
    ("RUT 12.345.678-K ok", "RUT 12.345.678-K ok"),
    (f"NIE {NIE} ok", "NIE {{ES_NIE}} ok"),
    (f"NIE {NIE_DASHED} ok", "NIE {{ES_NIE}} ok"),
    ("card 4111.1111.1111.1111 ok", "card {{CREDIT_CARD}} ok"),
    ("card 4111\xa01111\xa01111\xa01111 ok", "card {{CREDIT_CARD}} ok"),
    ("card 4111\u20091111\u20091111\u20091111 ok", "card {{CREDIT_CARD}} ok"),
    ("card 4111 1111\n1111 1111 ok", "card {{CREDIT_CARD}} ok"),
    ("card 4111\u200e1111\u200e1111\u200e1111 ok", "card {{CREDIT_CARD}} ok"),
    ("card 3714 496353\n98431 ok", "card {{CREDIT_CARD}} ok"),
    (f"card {FULLWIDTH} ok", "card {{CREDIT_CARD}} ok"),
    (f"card {ARABIC} ok", "card {{CREDIT_CARD}} ok"),
    ("card 4111111111111111\u200b1234 ok", "card {{CREDIT_CARD}}\u200b1234 ok"),
    ("mail núñez@example.com ok", "mail {{EMAIL}} ok"),
    (f"mail {NFD} ok", "mail {{EMAIL}} ok"),
    ("mail marta@exämple.com ok", "mail {{EMAIL}} ok"),
    ("mail marta.nunez%40example.com ok", "mail {{EMAIL}} ok"),
    ("mail marta@example.xn--p1ai ok", "mail {{EMAIL}} ok"),
    ("mail marta@example.XN--P1AI ok", "mail {{EMAIL}} ok"),
    (
        "メールはinfo@example.comまでお願いします",
        "メールは{{EMAIL}}までお願いします",
    ),
    (
        "ติดต่อinfo@example.comขอบคุณ",
        "ติดต่อ{{EMAIL}}ขอบคุณ",
    ),
    ("東" * 70 + "info@example.com", "東" * 70 + "{{EMAIL}}"),
    ("max@firma.deüber", "{{EMAIL}}über"),
    ("x\u200bES91 2100 0418 4502 0005 1332\n2024 total", "x\u200b{{IBAN}}\n2024 total"),
    ("\uff58ES91 2100 0418 4502 0005 1332\n2024 total", "\uff58{{IBAN}}\n2024 total"),
    ("\u00e9" * 70 + "info@example.com", "\u00e9" * 10 + "{{EMAIL}}"),
    ("Gr\u00fc\u00dfeinfo@x.com", "{{EMAIL}}"),
    ("mail иван@example.com ok", "mail иван@example.com ok"),
]


@pytest.mark.parametrize(("text", "expected"), CLEAN_CASES)
def test_clean_rubric(text: str, expected: str) -> None:
    assert clean(text) == expected


FLOOR_PREFIXES = [
    "x\u200b",
    "x\u00ad",
    "x\ufeff",
    "x\u200f",
    "1\u2060",
    "\uff58",
    "\uff29",
    "\uff11",
    "\u0661",
]


@pytest.mark.parametrize("prefix", FLOOR_PREFIXES)
def test_floor_scan_retreats(prefix: str) -> None:
    # The folded view glues the prefix to the IBAN, so only the floor scan of
    # the original finds it, and it must cut the line-break group as well.
    text = prefix + "ES91 2100 0418 4502 0005 1332\n2024 total"
    out = Scrubber(strategy=Mask()).clean(text)
    assert out.startswith(prefix) and out.endswith("\n2024 total")
    masked = out[len(prefix) : -len("\n2024 total")]
    assert masked == Mask()._apply("ES91 2100 0418 4502 0005 1332")


def test_folding_is_invisible_in_unmatched_text() -> None:
    text = "Total\xa0: 12\u202f€, ｘ"
    assert clean(text) == text


@pytest.mark.parametrize("detectors", [None, "all"])
def test_match_value_is_the_original_slice(detectors: str | None) -> None:
    s = Scrubber(detectors=sorted(_REGISTRY)) if detectors else Scrubber()
    for text in [*TEXTS, *(t for t, _ in CLEAN_CASES)]:
        for m in s.scan(text):
            assert m.value == text[m.start : m.end], (text, m)


def test_offsets_map_back_to_the_original() -> None:
    [m] = scan("x\xa0" + _iban("\xa0"))
    assert (m.name, m.start, m.end) == ("intl_iban", 2, 31)
    compact = "".join(IBAN_GROUPS)
    inside = f"x {compact[:12]}\u200b{compact[12:]} y"
    [m] = scan(inside)
    assert (m.start, m.end) == (2, 2 + len(compact) + 1)
    outside = f"x \u200b{compact}\u200b y"
    [m] = scan(outside)
    assert (m.start, m.end) == (3, 3 + len(compact))
    assert m.value == compact


def test_validate_false_keeps_one_line_break_and_no_retreat() -> None:
    s = Scrubber(detectors=["intl_iban", "intl_credit_card"], validate=False)
    texts = [
        "IBAN ES91 2100\n0418 4502\n0005 1332 ok",
        "card 4111\n1111\n1111 1111 ok",
        "card 4111 1111\n1111\n1111 ok",
        "IBAN ES91 2100 0418 4502 0005 1332 AND more",
    ]
    for text in texts:
        for m in s.scan(text):
            assert len(re.findall(r"\r\n|\r|\n", m.value)) <= 1, (text, m)
    [m] = s.scan(texts[-1])
    assert m.value == "ES91 2100 0418 4502 0005 1332 AND"


def test_retreat_never_beats_a_longer_valid_candidate() -> None:
    s = Scrubber()
    text = "IBAN ES91 2100 0418 4502 0005 1332 2024 x"
    [m] = [m for m in s.scan(text) if m.valid]
    assert m.value == _iban(" ")


class _Stub(Detector):
    region = "intl"
    feasibility = "high"
    default_enabled = False

    def validate(self, candidate: str) -> bool:
        return True


class _Left(_Stub):
    name = "_test_t_l"
    token = "T_L"
    pattern = re.compile("QQ-RRS", re.ASCII)


class _Right(_Stub):
    name = "_test_t_r"
    token = "T_R"
    pattern = re.compile("RR\u200bSS", re.ASCII)


@pytest.fixture
def stubs() -> Any:
    dets = [_Left(), _Right()]
    for d in dets:
        register(d)
    try:
        yield [d.name for d in dets]
    finally:
        for d in dets:
            _REGISTRY.pop(d.name, None)


def test_partial_overlap_keeps_the_floor_remainder(stubs: list[str]) -> None:
    text = "QQ-RR\u200bSS"
    s = Scrubber(detectors=stubs)
    assert s.clean(text) == "{{T_L}}{{T_R}}"
    found = [(m.name, m.start, m.end, m.value) for m in s.scan(text)]
    assert found == [("_test_t_l", 0, 7, "QQ-RR\u200bS"), ("_test_t_r", 7, 8, "S")]
    mask = Mask(keep=2)
    masked = Scrubber(detectors=stubs, strategy=mask).clean(text)
    assert masked == mask._apply("QQ-RR\u200bS") + "********"


def test_stable_tokens_share_folded_spellings() -> None:
    s = Scrubber(stable_tokens=True)
    tm = TokenMap()
    text = f"card {ARABIC} and {CARD}"
    assert s.clean(text, token_map=tm) == "card {{CREDIT_CARD_1}} and {{CREDIT_CARD_1}}"
    assert tm.to_map()["tokens"]["{{CREDIT_CARD_1}}"]["value"] == ARABIC
    one = TokenMap()
    single = f"card {ARABIC} ok, IBAN {_iban(chr(0xA0))} ok"
    out = s.clean(single, token_map=one)
    assert restore(out, one.to_map()) == single
    emails = TokenMap()
    out = s.clean(f"a núñez@example.com b {NFD}", token_map=emails)
    assert out == "a {{EMAIL_1}} b {{EMAIL_1}}"


KEY = b"0123456789abcdef0123456789abcdef"


def _digest_090(value: str, text_form: bool) -> str:
    folded = unicodedata.normalize("NFKC", value).casefold()
    if not text_form:
        folded = "".join(c for c in folded if c.isalnum()) or folded
    return hmac.new(KEY, folded.encode("utf-8"), hashlib.sha256).hexdigest()[:12]


def test_hash_digests_share_folded_spellings() -> None:
    s = Scrubber(strategy=Hash(key=KEY))
    ascii_out = s.clean(f"card {CARD}")
    assert ascii_out == "card {{CREDIT_CARD_" + _digest_090(CARD, False) + "}}"
    assert s.clean(f"card {ARABIC}") == ascii_out
    mail = s.clean("mail marta@example.com")
    assert mail == "mail {{EMAIL_" + _digest_090("marta@example.com", True) + "}}"
    assert s.clean("mail marta%40example.com") == mail


@pytest.fixture
def cli(monkeypatch: pytest.MonkeyPatch) -> Any:
    def boom() -> SelfIdentity:
        raise AssertionError("tests must never read the real identity")

    monkeypatch.setattr(capture, "read_self_identity", boom)

    def run(args: list[str], stdin: bytes) -> tuple[int, bytes]:
        out = io.BytesIO()
        stdout = io.TextIOWrapper(out, encoding="utf-8")
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin), encoding="utf-8"))
        monkeypatch.setattr(sys, "stdout", stdout)
        monkeypatch.setattr(sys, "stderr", io.StringIO())
        code = 0
        try:
            main(args)
        except SystemExit as exc:
            code = int(exc.code or 0)
        stdout.flush()
        return code, out.getvalue()

    return run


def test_transcript_redacts_folded_values(cli: Any) -> None:
    iban = _iban("\xa0")
    lines = [
        {"type": "user", "message": {"role": "user", "content": f"IBAN {iban} please"}},
        {"type": "user", "message": {"role": "user", "content": "DNI 12.345.678-Z ok"}},
    ]
    raw = "".join(json.dumps(x, ensure_ascii=False, separators=(",", ":")) + "\n" for x in lines)
    code, out = cli(["transcript", "-", "--format", "jsonl"], raw.encode("utf-8"))
    assert code == 0
    expected = raw.replace(iban, "{{IBAN_1}}").replace("12.345.678-Z", "{{ES_DNI_1}}")
    assert out.decode("utf-8") == expected


def test_value_group_over_floor_matches_masks_a_fixed_run(stubs: list[str]) -> None:
    # A credential value that covers a floor match (the card the zero-width space
    # hides from the folded view) or a floor fragment (S after T_L) wins the merge
    # and is masked as a fixed run, so no kept character shows.
    card = Scrubber(detectors=["secrets_assignment", "intl_credit_card"], strategy=Mask(keep=2))
    text = "password=4111111111111111\u200b1234 ok"
    assert [m.name for m in card.scan(text)] == ["secrets_assignment"]
    assert card.clean(text) == "password=******** ok"
    frag = Scrubber(detectors=["secrets_assignment", *stubs], strategy=Mask(keep=2))
    text = "password=QQ-RR\u200bSS ok"
    assert [m.name for m in frag.scan(text)] == ["secrets_assignment"]
    assert frag.clean(text) == "password=******** ok"


@pytest.mark.parametrize(
    ("text", "expected_clean", "expected_val"),
    [
        ("DB_PASS\u200bWORD=hunter22", "DB_PASS\u200bWORD={{SECRETS_ASSIGNMENT}}", "hunter22"),
        ("DB_PASSWORD\uff1dhunter22", "DB_PASSWORD\uff1d{{SECRETS_ASSIGNMENT}}", "hunter22"),
        (
            "DB_PASSWORD\uff1d\uff02hunter22\uff02",
            "DB_PASSWORD\uff1d\uff02{{SECRETS_ASSIGNMENT}}\uff02",
            "hunter22",
        ),
        (
            "DB_PASSWORD\uff1d\uff02correct horse\uff02",
            "DB_PASSWORD\uff1d\uff02{{SECRETS_ASSIGNMENT}}\uff02",
            "correct horse",
        ),
        (
            "DB_PASSWORD\uff1d\uff07hunter22\uff07",
            "DB_PASSWORD\uff1d\uff07{{SECRETS_ASSIGNMENT}}\uff07",
            "hunter22",
        ),
        (
            "DB_PASSWORD\u00a0=\u00a0hunter22",
            "DB_PASSWORD\u00a0=\u00a0{{SECRETS_ASSIGNMENT}}",
            "hunter22",
        ),
        (
            "DB_PASSWORD\u00a0= hunter22",
            "DB_PASSWORD\u00a0= {{SECRETS_ASSIGNMENT}}",
            "hunter22",
        ),
        (
            "DB_PASSWORD=hunter22\u200b",
            "DB_PASSWORD={{SECRETS_ASSIGNMENT}}",
            "hunter22\u200b",
        ),
        (
            "DB_PASSWORD=\u200bhunter22",
            "DB_PASSWORD={{SECRETS_ASSIGNMENT}}",
            "\u200bhunter22",
        ),
        (
            'DB_PASSWORD="\u200bhunter22\u200b"',
            'DB_PASSWORD="{{SECRETS_ASSIGNMENT}}"',
            "\u200bhunter22\u200b",
        ),
    ],
)
def test_assignment_folds_keys_operators_quotes_and_spaces(
    text: str, expected_clean: str, expected_val: str
) -> None:
    s = Scrubber(detectors=list(SECRET_DETECTORS))
    matches = [m for m in s.scan(text) if m.valid]
    assert len(matches) == 1
    m = matches[0]
    assert (m.name, m.value, m.valid) == ("secrets_assignment", expected_val, True)
    assert m.value == text[m.start : m.end]
    assert s.clean(text) == expected_clean

    tm = TokenMap()
    stable = Scrubber(detectors=list(SECRET_DETECTORS), stable_tokens=True, token_map=tm)
    out = stable.clean(text)
    assert out == expected_clean.replace("{{SECRETS_ASSIGNMENT}}", "{{SECRETS_ASSIGNMENT_1}}")
    assert restore(out, tm.to_map()) == text

    masked = Scrubber(detectors=list(SECRET_DETECTORS), strategy=Mask(keep=2)).clean(text)
    assert masked == text[: m.start] + "********" + text[m.end :]

    htm = TokenMap()
    hash_s = Scrubber(detectors=list(SECRET_DETECTORS), strategy=Hash(key=KEY), token_map=htm)
    hashed = hash_s.clean(text)
    digest = hmac.new(KEY, expected_val.encode("utf-8"), hashlib.sha256).hexdigest()[:12]
    assert hashed == expected_clean.replace(
        "{{SECRETS_ASSIGNMENT}}", f"{{{{SECRETS_ASSIGNMENT_{digest}}}}}"
    )
    assert restore(hashed, htm.to_map()) == text


@pytest.mark.parametrize(
    ("text", "expected_vals", "expected_clean"),
    [
        (
            "DB_PASSWORD=\uff02correct horse\uff02",
            ["\uff02", "correct horse"],
            "DB_PASSWORD={{SECRETS_ASSIGNMENT}}{{SECRETS_ASSIGNMENT}}\uff02",
        ),
        (
            "DB_PASSWORD=\uff02hunter22\uff02",
            ["\uff02", "hunter22", "\uff02"],
            "DB_PASSWORD={{SECRETS_ASSIGNMENT}}{{SECRETS_ASSIGNMENT}}{{SECRETS_ASSIGNMENT}}",
        ),
        (
            "DB_PASSWORD=\u00a0hunter22",
            ["\u00a0", "hunter22"],
            "DB_PASSWORD={{SECRETS_ASSIGNMENT}}{{SECRETS_ASSIGNMENT}}",
        ),
        (
            "DB_PASSWORD=hunter22\u00a0next",
            ["hunter22", "\u00a0next"],
            "DB_PASSWORD={{SECRETS_ASSIGNMENT}}{{SECRETS_ASSIGNMENT}}",
        ),
    ],
)
def test_assignment_preserves_floor_invariant_with_ascii_equals(
    text: str, expected_vals: list[str], expected_clean: str
) -> None:
    s = Scrubber(detectors=list(SECRET_DETECTORS))
    matches = [m for m in s.scan(text) if m.valid]
    assert [m.value for m in matches] == expected_vals
    assert all(m.value == text[m.start : m.end] for m in matches)
    assert s.clean(text) == expected_clean

    tm = TokenMap()
    out = Scrubber(detectors=list(SECRET_DETECTORS), stable_tokens=True, token_map=tm).clean(text)
    assert restore(out, tm.to_map()) == text

    masked = Scrubber(detectors=list(SECRET_DETECTORS), strategy=Mask(keep=2)).clean(text)
    assert masked == text[: matches[0].start] + "********" * len(matches) + text[matches[-1].end :]

    htm = TokenMap()
    hash_s = Scrubber(detectors=list(SECRET_DETECTORS), strategy=Hash(key=KEY), token_map=htm)
    hashed = hash_s.clean(text)
    assert restore(hashed, htm.to_map()) == text


def test_assignment_hash_uses_exact_raw_value() -> None:
    s = Scrubber(detectors=list(SECRET_DETECTORS), strategy=Hash(key=KEY))
    plain = s.clean("DB_PASSWORD=hunter22")
    zwsp_key = s.clean("DB_PASS\u200bWORD=hunter22")
    fw_op = s.clean("DB_PASSWORD\uff1dhunter22")
    zwsp_val = s.clean("DB_PASSWORD=hun\u200bter22")
    digest_plain = hmac.new(KEY, b"hunter22", hashlib.sha256).hexdigest()[:12]
    digest_zwsp = hmac.new(KEY, "hun\u200bter22".encode(), hashlib.sha256).hexdigest()[:12]
    assert digest_plain != digest_zwsp
    assert plain == f"DB_PASSWORD={{{{SECRETS_ASSIGNMENT_{digest_plain}}}}}"
    assert zwsp_key == f"DB_PASS\u200bWORD={{{{SECRETS_ASSIGNMENT_{digest_plain}}}}}"
    assert fw_op == f"DB_PASSWORD\uff1d{{{{SECRETS_ASSIGNMENT_{digest_plain}}}}}"
    assert zwsp_val == f"DB_PASSWORD={{{{SECRETS_ASSIGNMENT_{digest_zwsp}}}}}"


def test_assignment_mask_consistent_with_merge_grouped_for_folded_keys() -> None:
    iban = "DE89370400440532013000"
    for text in (f"DB_PASS\u200bWORD={iban}", f"DB_PASSWORD\uff1d{iban}"):
        s = Scrubber(detectors=["secrets_assignment", "intl_iban"], strategy="mask")
        assert [(m.name, m.value) for m in s.scan(text)] == [("intl_iban", iban)]
        assert s.clean(text) == text[: -len(iban)] + "********"


def test_assignment_validate_false_nested_foldable() -> None:
    text = 'TOKEN="{pass\u200bword=hunter22}"'
    assert (
        Scrubber(detectors=["secrets_assignment"], validate=True).clean(text)
        == 'TOKEN="{pass\u200bword={{SECRETS_ASSIGNMENT}}}"'
    )
    assert (
        Scrubber(detectors=["secrets_assignment"], validate=False).clean(text)
        == 'TOKEN="{{SECRETS_ASSIGNMENT}}"'
    )


@pytest.mark.parametrize(
    ("text", "expected_val", "expected_clean"),
    [
        (
            "postgres://admin:s3cr3t\u200b@db.internal:5432/prod",
            "admin:s3cr3t\u200b",
            "postgres://{{SECRETS_URL_CREDENTIALS}}@db.internal:5432/prod",
        ),
        (
            "postgres://\u200badmin:s3cr3t@db.internal:5432/prod",
            "\u200badmin:s3cr3t",
            "postgres://{{SECRETS_URL_CREDENTIALS}}@db.internal:5432/prod",
        ),
        (
            "postgres://admin:s3cr3t\u00ad@db.internal:5432/prod",
            "admin:s3cr3t\u00ad",
            "postgres://{{SECRETS_URL_CREDENTIALS}}@db.internal:5432/prod",
        ),
        (
            "postgres://\u200badmin:s3cr3t\u00ad@db.internal:5432/prod",
            "\u200badmin:s3cr3t\u00ad",
            "postgres://{{SECRETS_URL_CREDENTIALS}}@db.internal:5432/prod",
        ),
    ],
)
def test_url_credentials_boundary_removed_chars_single_match(
    text: str, expected_val: str, expected_clean: str
) -> None:
    s = Scrubber(detectors=list(SECRET_DETECTORS))
    matches = s.scan(text)
    assert len(matches) == 1
    m = matches[0]
    assert (m.name, m.value, m.valid) == ("secrets_url_credentials", expected_val, True)
    assert m.value == text[m.start : m.end]
    assert s.clean(text) == expected_clean

    tm = TokenMap()
    stable = Scrubber(detectors=list(SECRET_DETECTORS), stable_tokens=True, token_map=tm)
    out = stable.clean(text)
    assert out == expected_clean.replace(
        "{{SECRETS_URL_CREDENTIALS}}", "{{SECRETS_URL_CREDENTIALS_1}}"
    )
    assert len(tm.to_map()["tokens"]) == 1
    assert restore(out, tm.to_map()) == text

    masked = Scrubber(detectors=list(SECRET_DETECTORS), strategy=Mask(keep=2)).clean(text)
    assert masked == text[: m.start] + "********" + text[m.end :]

    digest = hmac.new(KEY, expected_val.encode("utf-8"), hashlib.sha256).hexdigest()[:12]
    hashed = Scrubber(detectors=list(SECRET_DETECTORS), strategy=Hash(key=KEY)).clean(text)
    assert hashed == expected_clean.replace(
        "{{SECRETS_URL_CREDENTIALS}}", f"{{{{SECRETS_URL_CREDENTIALS_{digest}}}}}"
    )


class _BridgePart(_Stub):
    name = "_test_bridge_part"
    token = "BPART"
    pattern = re.compile(r"AA\d{2}", re.ASCII)


class _BridgeWhole(_Stub):
    name = "_test_bridge_whole"
    token = "BWHOLE"
    region = "secrets"
    pattern = re.compile(r"(?:\u200b)?AA\d{2}\u200bAA\d{2}(?:\u200b)?", re.ASCII)


class _BridgeSpanFolded(_Stub):
    name = "_test_bridge_span_folded"
    token = "BSF"
    pattern = re.compile(r"AA\d{2}BB\d{2}", re.ASCII)


class _LeftSecretFloor(_Stub):
    name = "_test_left_secret"
    token = "LSEC"
    region = "secrets"
    pattern = re.compile(r"\u200bAA\d{2}", re.ASCII)


class _RightSecretFloor(_Stub):
    name = "_test_right_secret"
    token = "RSEC"
    region = "secrets"
    pattern = re.compile(r"BB\d{2}\u200b", re.ASCII)


def test_merge_floor_widens_bridging_and_keeps_fixed_mask() -> None:
    dets: list[Detector] = [
        _BridgePart(),
        _BridgeWhole(),
        _BridgeSpanFolded(),
        _LeftSecretFloor(),
        _RightSecretFloor(),
    ]
    for d in dets:
        register(d)
    try:
        bridge_text = "\u200bAA11\u200bAA22\u200b"
        bs = Scrubber(detectors=["_test_bridge_part", "_test_bridge_whole"], strategy=Mask(keep=2))
        b_matches = [(m.name, m.start, m.end, m.value) for m in bs.scan(bridge_text)]
        assert b_matches == [
            ("_test_bridge_part", 0, 6, "\u200bAA11\u200b"),
            ("_test_bridge_part", 6, 11, "AA22\u200b"),
        ]
        assert bs.clean(bridge_text) == "****************"

        two_sides = "\u200bAA11BB22\u200b"
        ts = Scrubber(
            detectors=["_test_bridge_span_folded", "_test_left_secret", "_test_right_secret"],
            strategy=Mask(keep=2),
        )
        t_matches = [(m.name, m.start, m.end, m.value) for m in ts.scan(two_sides)]
        assert t_matches == [("_test_bridge_span_folded", 0, 10, "\u200bAA11BB22\u200b")]
        assert ts.clean(two_sides) == "********"
    finally:
        for d in dets:
            _REGISTRY.pop(d.name, None)


@pytest.mark.parametrize(
    ("label", "make"),
    [
        ("zwsp_key_fw_eq", lambda n: repeat("DB_PASS\u200bWORD\uff1d", n)),
        ("zwsp_eq_repeat", lambda n: repeat("password\u200b=", n)),
        ("nbsp_eq_repeat", lambda n: repeat("password\u00a0=\u00a0", n)),
        ("zwsp_key_long", lambda n: "DB_PASS" + "\u200b" * n + "WORD=hunter22"),
        ("zwsp_val_interleaved", lambda n: "DB_PASSWORD=" + repeat("a\u200b", n)),
    ],
)
def test_assignment_foldable_redos_is_linear(label: str, make: Any) -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    cfg = Config(n=5_000)
    ok, small, large, ts, tl = _check_growth(
        s.scan, make, cfg.n, cfg.scrubber_slack_s, cfg, lambda: None
    )
    assert ok, f"{label}: t({small})={ts:.4f}s t({large})={tl:.4f}s"
