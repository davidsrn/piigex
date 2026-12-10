from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from types import ModuleType

import pytest
from _timing import cpu_per_call

from piigex import Match, Scrubber, clean, clean_json, scan, scan_json
from piigex.detectors import get_registry
from piigex.transcript.redactor import TranscriptRedactor

ROOT = Path(__file__).resolve().parent.parent
NBSP = "\u00a0"

BIC_WORDS = (  # noqa: SIM905
    "ACTIVITY ARGUMENT BINDINGS CONTROLS CUSTOMER DATABASE DEADLINE DOCUMENT FILENAME "
    "HEADLINE HOMEPAGE HOSTNAME LANGUAGE MESSAGES MODIFIED MONITORS OPERATOR PACKAGES "
    "PIPELINE PLATFORM PROPERTY REDIRECT REGISTER RELEASED REQUESTS SETTINGS SNAPSHOT "
    "SUBJECTS SUPPLIER TEMPLATE TERMINAL UNSIGNED UPLOADED USERNAME WARNINGS"
).split()

SA = "{{SECRETS_ASSIGNMENT}}"


def _script(name: str) -> ModuleType:
    module = sys.modules.get(f"_script_{name}")
    if module is None:
        spec = importlib.util.spec_from_file_location(
            f"_script_{name}", ROOT / "scripts" / f"{name}.py"
        )
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
    return module


# R1: start guard ------------------------------------------------------------

R1_ROWS = [
    ("lat -3.7037902", "lat -3.7037902"),
    (f"lat{NBSP}-3.7037902", f"lat{NBSP}-3.7037902"),
    ("card 4111111111111111.0", "card {{CREDIT_CARD}}.0"),
    ("NPI 1234567893.0", "NPI {{US_NPI}}.0"),
    ("SSN 123456789.0", "SSN {{US_SSN}}.0"),
    ("x = 3,7037902", "x = 3,{{SI_MATICNA}}"),
    ("foo,123456789,bar", "foo,{{PT_NIF}},bar"),
    ("backup.2024.12.10.123456789", "backup.2024.12.10.123456789"),
]


@pytest.mark.parametrize("text,expected", R1_ROWS)
def test_r1_start_guard(text: str, expected: str) -> None:
    assert clean(text) == expected


def test_r1_applies_without_validation() -> None:
    s = Scrubber(validate=False)
    text = "lat -3.7037902"
    guarded = text.index("7")
    assert all(m.start != guarded for m in s.scan(text))
    assert all(m.start != text.rindex(".") + 1 for m in s.scan("backup.2024.12.10.123456789"))


def test_r1_guarded_candidate_is_not_reported_invalid() -> None:
    assert [m for m in scan("lat -3.7037902") if m.start == 7] == []


# R2: keyword-gated BIC ------------------------------------------------------


@pytest.mark.parametrize("word", BIC_WORDS)
def test_r2_bic_word_set_unchanged(word: str) -> None:
    assert clean(word) == word
    assert clean(f"class {word}:") == f"class {word}:"
    assert all(m.name != "intl_bic" for m in scan(word))


R2_UNCHANGED = [f"class{NBSP}DATABASE:", "DEUTDEDB", '["DEUTDEDB"]', "DEUTDEDB (BIC)"]

R2_REDACTED = [
    ("BIC: DEUTDEDB", "BIC: {{BIC}}"),
    ("BIC/SWIFT: DEUTDEDB", "BIC/SWIFT: {{BIC}}"),
    ("IBAN DE89370400440532013000 BIC DEUTDEDDXXX", "IBAN {{IBAN}} BIC {{BIC}}"),
    ("CITIUS33", "{{BIC}}"),
    ("swift code DEUTDEDB", "swift code {{BIC}}"),
    ("bank: DEUTDEDB", "bank: {{BIC}}"),
]


@pytest.mark.parametrize("text", R2_UNCHANGED)
def test_r2_unchanged(text: str) -> None:
    assert clean(text) == text


@pytest.mark.parametrize("text,expected", R2_REDACTED)
def test_r2_redacted(text: str, expected: str) -> None:
    assert clean(text) == expected


def test_r2_json() -> None:
    obj = {
        "bic": "DEUTDEDB",
        "codes": ["DEUTDEDB"],
        "swift": [["DEUTDEDB"]],
        "x": {"y": "DEUTDEDB"},
    }
    assert clean_json(obj) == {
        "bic": "{{BIC}}",
        "codes": ["DEUTDEDB"],
        "swift": [["{{BIC}}"]],
        "x": {"y": "DEUTDEDB"},
    }
    assert clean_json(["DEUTDEDB"]) == ["DEUTDEDB"]
    assert [(m.name, m.path) for m in scan_json(obj) if m.valid] == [
        ("intl_bic", "bic"),
        ("intl_bic", "swift[0][0]"),
    ]
    assert [m for m in scan_json(["DEUTDEDB"]) if m.name == "intl_bic"] == []


def test_r2_json_tuple_and_non_string_key() -> None:
    assert clean_json({"bic": ("DEUTDEDB",)}) == {"bic": ("{{BIC}}",)}
    assert clean_json({1: "DEUTDEDB"}) == {1: "DEUTDEDB"}
    assert clean_json({"bic": {"y": "DEUTDEDB"}}) == {"bic": {"y": "DEUTDEDB"}}


@pytest.mark.parametrize("key", ["swiftCode", "bicCode", "bankBic", "id", "code"])
def test_r2_json_key_closed(key: str) -> None:
    assert clean_json({key: "DEUTDEDB"}) == {key: "DEUTDEDB"}


@pytest.mark.parametrize("key", ["bic_code", "swift-code", "bank_bic", "BIC", "iban"])
def test_r2_json_key_open(key: str) -> None:
    assert clean_json({key: "DEUTDEDB"}) == {key: "{{BIC}}"}


def test_r2_applies_without_validation() -> None:
    s = Scrubber(detectors=["intl_bic"], validate=False)
    assert s.clean("DATABASE") == "DATABASE"
    assert s.clean("BIC DATABASE") == "BIC {{BIC}}"
    assert s.clean_json({"bic": "DATABASE"}) == {"bic": "{{BIC}}"}


def test_r2_removed_candidate_is_not_reported_invalid() -> None:
    assert Scrubber(detectors=["intl_bic"]).scan("XXXXXYYY") == []
    assert Scrubber(detectors=["intl_bic"]).scan("BIC XXXXXYYY")[0].valid is False


def test_r2_transcript_cache_uses_key_hint() -> None:
    r = TranscriptRedactor()
    out = r.redact_json([{"id": "DEUTDEDB"}, {"bic": "DEUTDEDB"}]).data
    assert out == [{"id": "DEUTDEDB"}, {"bic": "{{BIC_1}}"}]
    out = r.redact_json([{"bic": "DEUTDEDB"}, {"id": "DEUTDEDB"}]).data
    assert out == [{"bic": "{{BIC_1}}"}, {"id": "DEUTDEDB"}]


def test_r2_gate_without_context_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(type(get_registry()["intl_bic"]), "context", ())
    with pytest.raises(ValueError, match="intl_bic"):
        Scrubber()


@pytest.mark.parametrize("flags", [re.ASCII | re.IGNORECASE, re.ASCII | re.MULTILINE, 0])
def test_r2_gate_with_extra_flags_raises(monkeypatch: pytest.MonkeyPatch, flags: int) -> None:
    gate = re.compile(r"[A-Z]{8}(?:[A-Z]{3})?", flags)
    monkeypatch.setattr(type(get_registry()["intl_bic"]), "needs_context", gate)
    with pytest.raises(ValueError, match="intl_bic"):
        Scrubber()


# R3: IPv4 and MAC -----------------------------------------------------------

R3_UNCHANGED = [
    "127.0.0.1",
    "0.0.0.0",
    "255.255.255.255",
    "255.255.255.0",
    "255.255.0.0",
    "128.0.0.0",
    "192.0.0.0",
    "224.0.0.251",
    "240.0.0.1",
    "00:00:00:00:00:00",
    "ff:ff:ff:ff:ff:ff",
    "FF-FF-FF-FF-FF-FF",
    "0000.0000.0000",
    "ffff.FFFF.ffff",
    "127.255.255.254",
    "239.255.255.250",
    "255.255.255.252",
]

R3_IPV4_REDACTED = [
    "192.168.1.20",
    "10.0.0.5",
    "100.64.0.7",
    "169.254.10.20",
    "0.1.2.3",
    "ip=10.0.0.5",
    "<ip>10.0.0.5</ip>",
    "ip.addr==192.168.1.20",
    "src != 10.0.0.5",
    "ip >= 10.0.0.0",
    "foo==1.2.3.4",
    "ssh alice@192.168.1.20",
    "126.255.255.255",
    "223.255.255.255",
]


@pytest.mark.parametrize("text", R3_UNCHANGED)
def test_r3_unchanged(text: str) -> None:
    assert clean(text) == text


def _ipv4_redacted(text: str) -> str:
    addr = re.search(r"\d+\.\d+\.\d+\.\d+", text)
    assert addr is not None
    return text.replace(addr.group(0), "{{IPV4}}")


@pytest.mark.parametrize("text", R3_IPV4_REDACTED)
def test_r3_ipv4_redacted(text: str) -> None:
    assert clean(text) == _ipv4_redacted(text)


def test_r3_mac_redacted() -> None:
    assert clean("00:11:22:33:44:55") == "{{MAC}}"
    assert clean("00:00:00:00:00:01") == "{{MAC}}"


# R4: secrets_assignment ------------------------------------------------------

R4_ROWS = [
    ("def login(username: str, password: str) -> Token:", None),
    ("connect(password: SecretStr)", None),
    ("token: Optional[str] = None", None),
    ("api_key: SecretStr = Field()", None),
    ("password: str", None),
    ("f(token=abc123def)", f"f(token={SA})"),
    ("login(password=Welcome(1))", f"login(password={SA})"),
    (
        "Credentials (user: ana, password: CloudService)",
        f"Credentials (user: ana, password: {SA})",
    ),
    ('password: str = "hunter22"', f'password: str = "{SA}"'),
    ('password: PasswordStr = "hunter22"', f'password: {SA} = "{SA}"'),
    ("password: hunter22 = old one", f"password: {SA} = old one"),
    ('password: hunter22 = ""', f'password: {SA} = ""'),
    ("password: `S3cretP4ss`", f"password: {SA}"),
    ("Use password: `S3cretP4ss` to log in", f"Use password: {SA} to log in"),
    ("password: CloudService, user: ana", f"password: {SA} user: ana"),
    ("{user: ana, password: BlueState, host: db}", f"{{user: ana, password: {SA} host: db}}"),
    ("token: YWJjZGVmZ2hpams=", f"token: {SA}"),
    ("password=password", f"password={SA}"),
    ("const token = await getToken();", f"const token = {SA} getToken();"),
    ("export OPENAI_API_KEY=$(cat ~/.openai)", f"export OPENAI_API_KEY={SA} ~/.openai)"),
    ("secret = `cat key.txt`", f"secret = {SA} key.txt`"),
    ("api_key=api_key", f"api_key={SA}"),
    ("auth: AuthConfig", f"auth: {SA}"),
    ("def f(api_key=api_key):", f"def f(api_key={SA}"),
    ("def f(password: Optional[str] = None):", f"def f(password: Optional[str] = {SA}"),
    ("f(a, [b(token=abc123def)])", f"f(a, [b(token={SA})])"),
    ("x = (token=abc123def))", f"x = (token={SA})"),
]

R4_WHOLE = [
    "PASSWORD=Tr0ub4dor);",
    "PASSWORD=hunter22;",
    "PASSWORD=MyPassword1",
    "PASSWORD=Password_123",
    "PASSWORD=SuperSecret1",
    "PASSWORD=Secret_2024",
    "PASSWORD=Token_9xQ",
    "password: CloudService",
    "password: BlueState",
    "password: hunter22",
    "password: CorrectHorse",
    "PASSWORD=Tr0ub4dor)",
    "DB_PASSWORD=Welcome(1);",
]


def _whole(text: str) -> str:
    cut = text.index(": ") + 2 if ": " in text else text.index("=") + 1
    return text[:cut] + SA


ALL_R4 = [(t, t if e is None else e) for t, e in R4_ROWS] + [(t, _whole(t)) for t in R4_WHOLE]

_NUMBERED = re.compile(r"\{\{([A-Z0-9_]+?)_\d+\}\}")


@pytest.fixture(scope="module")
def secrets() -> Scrubber:
    return Scrubber(detectors=["secrets_assignment"])


@pytest.mark.parametrize("text,expected", ALL_R4)
def test_r4_secrets_assignment(secrets: Scrubber, text: str, expected: str) -> None:
    assert secrets.clean(text) == expected


@pytest.mark.parametrize("text,expected", ALL_R4)
def test_r4_transcript_matches(text: str, expected: str) -> None:
    r = TranscriptRedactor(detectors=["secrets_assignment"], secrets=False)
    out = r.redact_text(text, format="text").text
    assert _NUMBERED.sub(r"{{\1}}", out) == expected


def test_r4c_type_reported_as_second_match(secrets: Scrubber) -> None:
    text = 'password: PasswordStr = "hunter22"'
    got = [(m.value, m.valid) for m in secrets.scan(text)]
    assert got == [("PasswordStr", True), ("hunter22", True)]
    assert [m.value for m in secrets.scan('password: str = "hunter22"')] == ["hunter22"]


def test_r4d_keyed_json_password(secrets: Scrubber) -> None:
    assert secrets.clean_json({"password": "password"}) == {"password": SA}


@pytest.mark.parametrize(
    "text,expected",
    [
        ("f(\ntoken=abc123def)", f"f(\ntoken={SA}"),
        ("f(\r\ntoken=abc123def)", f"f(\r\ntoken={SA}"),
        ("g(x) token=abc123def)", f"g(x) token={SA}"),
        ("f(a)\nf(token=abc123def) token=abc123def)", f"f(a)\nf(token={SA}) token={SA}"),
        ("[f(token=abc123def)]", f"[f(token={SA})]"),
    ],
)
def test_r4a_reads_brackets_on_the_key_line_only(
    secrets: Scrubber, text: str, expected: str
) -> None:
    assert secrets.clean(text) == expected


def test_value_spans_crash_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_args: object) -> list[tuple[int, int, bool, bool]]:
        raise RuntimeError("hook failed")

    monkeypatch.setattr(type(get_registry()["secrets_assignment"]), "_value_spans", boom)
    s = Scrubber(detectors=["secrets_assignment"])
    assert s.clean('password: hunter22 = ""') == f'password: {SA} = ""'
    assert "hunter22" not in s.clean('password: str = "hunter22"')
    assert s.clean("token=abc123def") == f"token={SA}"


# R4 cost: a closer or a type name must not make the scan re-read the line. Each
# input is timed against the same text with the "(" removed, which does no R4a
# or R4b work, so the ratio does not depend on the machine. Before the forward
# bracket state the ratio was above 20; it is about 1.5 now (dev: about 1).
R4_COST = [
    ("f(token=abcdefgh) " * 20000, "f token=abcdefgh) " * 20000),
    (
        "login(password: str, token: str, secret: str) " * 8000,
        "login password: str, token: str, secret: str) " * 8000,
    ),
]


@pytest.mark.parametrize("text,control", R4_COST, ids=["closers", "arguments"])
def test_r4_cost_is_linear(secrets: Scrubber, text: str, control: str) -> None:
    assert len(secrets.scan(text)) == len(secrets.scan(control))
    spent = min(cpu_per_call(secrets.scan, text) for _ in range(3))
    base = min(cpu_per_call(secrets.scan, control) for _ in range(3))
    assert spent < 2.5 * base, f"{spent:.3f}s against {base:.3f}s"


# Floor scan (M6.3) ----------------------------------------------------------

CLEAN_ROWS = (
    R1_ROWS
    + [(w, w) for w in BIC_WORDS]
    + [(f"class {w}:", f"class {w}:") for w in BIC_WORDS]
    + [(t, t) for t in R2_UNCHANGED]
    + R2_REDACTED
    + [(t, t) for t in R3_UNCHANGED]
    + [(t, _ipv4_redacted(t)) for t in R3_IPV4_REDACTED]
    + [("00:11:22:33:44:55", "{{MAC}}"), ("00:00:00:00:00:01", "{{MAC}}")]
)


@pytest.mark.parametrize("text,expected", CLEAN_ROWS)
def test_floor_scan_nbsp_prefix(monkeypatch: pytest.MonkeyPatch, text: str, expected: str) -> None:
    # A leading NBSP sends the line through the folded scan and the floor scan,
    # and the floor scan sees the original text.
    seen: list[str] = []
    real = Scrubber._scan_text

    def spy(self: Scrubber, t: str, retreat: bool, hint: str | None = None) -> list[Match]:
        seen.append(t)
        return real(self, t, retreat, hint)

    monkeypatch.setattr(Scrubber, "_scan_text", spy)
    assert clean(NBSP + text) == NBSP + expected
    assert NBSP + text in seen


@pytest.mark.parametrize("text,expected", ALL_R4)
def test_floor_scan_nbsp_prefix_secrets(secrets: Scrubber, text: str, expected: str) -> None:
    assert secrets.clean(NBSP + text) == NBSP + expected


@pytest.mark.parametrize("text", [f"lat{NBSP}-3.7037902", f"class{NBSP}DATABASE:"])
def test_floor_scan_alone_applies_r1_and_r2(text: str) -> None:
    s = Scrubber()
    assert [m for m in s._scan_text(text, s._retreat) if m.valid] == []


def test_floor_scan_gets_key_hint() -> None:
    s = Scrubber(detectors=["intl_bic"])
    assert [m.name for m in s._scan_text(f"x{NBSP}DEUTDEDB", True, "bic")] == ["intl_bic"]
    assert s._scan_text(f"x{NBSP}DEUTDEDB", True, None) == []
    assert clean_json({"bic": f"{NBSP}DEUTDEDB"}) == {"bic": f"{NBSP}{{{{BIC}}}}"}
    assert clean_json({"id": f"{NBSP}DEUTDEDB"}) == {"id": f"{NBSP}DEUTDEDB"}


def test_url_credentials_keep_password_placeholder() -> None:
    s = Scrubber(detectors=["secrets_url_credentials"])
    assert s.clean("postgres://user:password@db/x") == "postgres://user:password@db/x"


# Probe ----------------------------------------------------------------------


def test_probe_rows_have_no_redactions() -> None:
    probe = _script("precision_probe")
    s = Scrubber()
    for row in ("lat", "backup", "bic"):
        assert probe.redacted(s, row, 2000)[0] == 0, row


def test_utf8_audit_sees_key_hint(monkeypatch: pytest.MonkeyPatch) -> None:
    from piigex.transcript import redactor

    seen: list[str | None] = []
    count = redactor._StrayCheck.count_utf8

    def spy(self: redactor._StrayCheck, text: str) -> int:
        seen.append(getattr(self.scrubber, "hint", None))
        return count(self, text)

    monkeypatch.setattr(redactor._StrayCheck, "count_utf8", spy)
    # More Windows-1252 bytes than UTF-8 sequences: read as cp1252, audited as UTF-8 too.
    data = '{"bic": "DEUTDEDB", "note": "café ñandú '.encode("cp1252") + b'\xc3\xa9"}'
    result = TranscriptRedactor().redact_bytes(data, format="json")
    assert result.report["encoding"] == "cp1252"
    assert "{{BIC_1}}" in result.text
    assert "bic" in seen


def test_r1_applies_to_the_folded_view() -> None:
    # R1 runs on the folded view, where the zero-width spaces are gone, so the
    # DNI after "v1." starts no match there. The floor scan of the original text
    # still finds the unbroken DNI, whose start follows a zero-width space.
    zw = "\u200b"
    assert clean(f"v1.{zw}1234{zw}5678Z") == f"v1.{zw}1234{zw}5678Z"
    assert clean(f"v1.{zw}12345678Z") == f"v1.{zw}{{{{ES_DNI}}}}"
