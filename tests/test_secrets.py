from __future__ import annotations

import base64
import json
import time

import pytest

from piigex import Scrubber, scan
from piigex.detectors import get_detectors, get_registry
from piigex.presets import SECRET_DETECTORS

# All keys below are synthetic: correct shape, made-up content.

ALNUM36 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
AWS = "AKIA" + "ABCDEFGHIJKLMNO1"
GHP = "ghp_" + ALNUM36
OPENAI = "sk-proj-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0"
ANTHROPIC = "sk-ant-api03-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8_-Qr9"
STRIPE = "sk_live_" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn"


def _b64(obj: object) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


JWT = _b64({"alg": "HS256", "typ": "JWT"}) + "." + _b64({"sub": "42"}) + "." + "SigSigSig0123_-abc"
JWT_NO_ALG = _b64({"typ": "JWT", "x": 1}) + "." + _b64({"sub": "42"}) + "." + "SigSigSig0123_-abc"

PEM_BODY = (
    "MIIEowIBAAKCAQEAabcdefghijklmnopqrstuvwxyz0123456789+/\nQUJDREVGR0hJSktMTU5PUFFSU1RVVg=="
)
PEM = f"-----BEGIN RSA PRIVATE KEY-----\n{PEM_BODY}\n-----END RSA PRIVATE KEY-----"

VALID: list[tuple[str, str]] = [
    ("secrets_aws_access_key", AWS),
    ("secrets_aws_access_key", "ASIA" + "QRSTUVWXYZ234567"),
    ("secrets_aws_access_key", "ABIA" + "A1B2C3D4E5F6G7H8"),
    ("secrets_aws_access_key", "ACCA" + "ZYXWVUTSRQPONML9"),
    ("secrets_github_token", GHP),
    ("secrets_github_token", "gho_" + ALNUM36.lower()),
    ("secrets_github_token", "ghs_" + ALNUM36 + "abc"),
    ("secrets_github_token", "github_pat_" + "11ABCDEFG0123456789_abcdefghijKLMNOP"),
    ("secrets_gitlab_token", "glpat-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn"),
    ("secrets_gitlab_token", "gldt-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn_-"),
    ("secrets_gitlab_token", "glrt-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn"),
    ("secrets_gitlab_token", "glptt-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn"),
    ("secrets_slack_token", "xoxb-" + "1234567890-abcdefABCDEF"),
    ("secrets_slack_token", "xoxp-" + "12345-67890-abcdef"),
    ("secrets_slack_token", "https://hooks.slack.com/services/T0ABC123/B0DEF456/Ab1Cd2Ef3Gh4"),
    ("secrets_stripe_key", STRIPE),
    ("secrets_stripe_key", "rk_test_" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn"),
    ("secrets_anthropic_key", ANTHROPIC),
    ("secrets_anthropic_key", "sk-ant-admin01-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn"),
    ("secrets_anthropic_key", "sk-ant-oat01-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn"),
    ("secrets_openai_key", OPENAI),
    ("secrets_openai_key", "sk-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2Yz3Ab4Cd5Ef6"),
    ("secrets_openai_key", "sk-svcacct-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn"),
    ("secrets_openai_key", "sk-admin-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn"),
    ("secrets_google_api_key", "AIza" + "Sy" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6_"),
    ("secrets_jwt", JWT),
    ("secrets_private_key", PEM),
    ("secrets_private_key", PEM.replace("RSA ", "")),
    ("secrets_private_key", PEM.replace("RSA ", "OPENSSH ")),
    ("secrets_private_key", PEM.replace("RSA ", "ENCRYPTED ")),
]

INVALID: list[tuple[str, str]] = [
    ("secrets_aws_access_key", "AKIA" + "ABCDEFGHIJKLMNO"),  # 15 chars
    ("secrets_aws_access_key", "AKIA" + "abcdefghijklmnop"),  # lowercase
    ("secrets_aws_access_key", "AKIB" + "ABCDEFGHIJKLMNOP"),  # unknown prefix
    ("secrets_aws_access_key", "AKIA" + "X" * 16),  # placeholder
    ("secrets_github_token", "ghp_" + ALNUM36[:35]),  # too short
    ("secrets_github_token", "ghx_" + ALNUM36),  # unknown type
    ("secrets_github_token", "github_pat_" + "short"),
    ("secrets_gitlab_token", "glpat-" + "short"),
    ("secrets_gitlab_token", "glxx-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn"),
    ("secrets_slack_token", "xoxz-" + "1234567890-abcdef"),
    ("secrets_slack_token", "xoxb-" + "123"),
    ("secrets_stripe_key", "pk_live_" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn"),  # publishable
    ("secrets_stripe_key", "sk_live_" + "short"),
    ("secrets_anthropic_key", "sk-ant-api-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn"),  # no version
    ("secrets_anthropic_key", "sk-ant-api03-" + "short"),
    ("secrets_openai_key", "sk-" + "short1"),
    ("secrets_openai_key", "sk-" + "this-is-just-a-kebab-name"),  # no digit
    ("secrets_google_api_key", "AIza" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6q7"),  # 34
    ("secrets_google_api_key", "AIza" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6q7r8"),  # 36
    ("secrets_jwt", JWT_NO_ALG),
    ("secrets_jwt", "eyJnotbase64!!.eyJabcdef.abcdefghijkl"),
    ("secrets_jwt", "eyJ" + "abcdefg" + ".eyJabcdefg.abcdefghijkl"),  # header not JSON
    ("secrets_private_key", PEM.replace("END RSA", "END EC")),  # labels differ
    ("secrets_private_key", "-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----"),
]


@pytest.mark.parametrize("name,value", VALID)
def test_secret_valid(name: str, value: str) -> None:
    matches = Scrubber(detectors=[name]).scan(value)
    assert len(matches) == 1
    assert matches[0].valid
    assert (matches[0].start, matches[0].end) == (0, len(value))
    assert matches[0].name == name


@pytest.mark.parametrize("name,value", INVALID)
def test_secret_invalid(name: str, value: str) -> None:
    matches = Scrubber(detectors=[name]).scan(value)
    assert all(not m.valid for m in matches)


@pytest.mark.parametrize("name,value", VALID)
def test_secret_embedded_and_case_preserved(name: str, value: str) -> None:
    s = Scrubber(detectors=[name], stable_tokens=True)
    text = f"here it is: {value} (do not share)"
    m = s.scan(text)
    assert len(m) == 1
    assert text[m[0].start : m[0].end] == value
    det = get_registry()[name]
    assert det.normalize(value) == value
    out = s.clean(f"{value} and again {value}")
    assert out.count(f"{{{{{det.token}_1}}}}") == 2


@pytest.mark.parametrize(
    "name,text",
    [
        ("secrets_aws_access_key", "x" + AWS),
        ("secrets_aws_access_key", AWS + "Z"),
        ("secrets_github_token", "my" + GHP),
        ("secrets_github_token", GHP + "_x"),
        ("secrets_stripe_key", "a" + STRIPE),
        ("secrets_openai_key", "task-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8"),
        ("secrets_google_api_key", "xAIza" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6q7r"),
    ],
)
def test_secret_not_inside_word(name: str, text: str) -> None:
    assert [m for m in Scrubber(detectors=[name]).scan(text) if m.valid] == []


def test_anthropic_key_not_tagged_openai() -> None:
    s = Scrubber(detectors=list(SECRET_DETECTORS))
    m = s.scan(ANTHROPIC)
    assert [x.name for x in m] == ["secrets_anthropic_key"]
    assert Scrubber(detectors=["secrets_openai_key"]).scan(ANTHROPIC) == []


def test_stripe_and_openai_separate() -> None:
    s = Scrubber(detectors=list(SECRET_DETECTORS))
    assert [x.name for x in s.scan(STRIPE)] == ["secrets_stripe_key"]
    assert Scrubber(detectors=["secrets_openai_key"]).scan(STRIPE) == []
    assert [x.name for x in s.scan(OPENAI)] == ["secrets_openai_key"]
    assert Scrubber(detectors=["secrets_stripe_key"]).scan(OPENAI) == []


def test_private_key_escaped_newlines() -> None:
    escaped = PEM.replace("\n", "\\n")
    text = '{"key": "' + escaped + '", "next": 1}'
    s = Scrubber(detectors=["secrets_private_key"])
    m = s.scan(text)
    assert len(m) == 1 and m[0].valid
    assert m[0].value == escaped
    assert s.clean(text) == '{"key": "{{SECRETS_PRIVATE_KEY}}", "next": 1}'


def test_private_key_multiline_in_text() -> None:
    text = f"key file:\n{PEM}\nend of paste"
    s = Scrubber(detectors=["secrets_private_key"])
    assert s.clean(text) == "key file:\n{{SECRETS_PRIVATE_KEY}}\nend of paste"


def test_private_key_two_blocks_and_truncated_block() -> None:
    s = Scrubber(detectors=["secrets_private_key"])
    assert s.clean(f"{PEM}\n{PEM}") == "{{SECRETS_PRIVATE_KEY}}\n{{SECRETS_PRIVATE_KEY}}"
    truncated = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n"
    assert s.clean(truncated + PEM) == truncated + "{{SECRETS_PRIVATE_KEY}}"


def test_jwt_bad_header_kept() -> None:
    s = Scrubber(detectors=["secrets_jwt"])
    assert s.clean(JWT_NO_ALG) == JWT_NO_ALG
    assert s.clean(f"Bearer {JWT}") == "Bearer {{SECRETS_JWT}}"


@pytest.mark.parametrize(
    "text,expected",
    [
        ("postgres://user:hunter2@db:5432/x", "postgres://{{SECRETS_URL_CREDENTIALS}}@db:5432/x"),
        ("see https://user:pa55@host/path", "see https://{{SECRETS_URL_CREDENTIALS}}@host/path"),
        ("redis://default:s3cr3t@cache:6379", "redis://{{SECRETS_URL_CREDENTIALS}}@cache:6379"),
    ],
)
def test_url_credentials_span(text: str, expected: str) -> None:
    s = Scrubber(detectors=["secrets_url_credentials"])
    assert s.clean(text) == expected
    assert s.clean(expected) == expected


@pytest.mark.parametrize(
    "text",
    [
        "postgres://user:***@db/x",
        "postgres://user:password@db/x",
        "postgres://user:<password>@db/x",
        "postgres://user:${DB_PASS}@db/x",
        "postgres://user:$DB_PASS@db/x",
        "postgres://user:xxxx@db/x",
        "https://host:8080/path",
        "ssh://git@github.com/x",
    ],
)
def test_url_credentials_placeholders(text: str) -> None:
    assert Scrubber(detectors=["secrets_url_credentials"]).clean(text) == text


@pytest.mark.parametrize(
    "text,expected",
    [
        ("DB_PASSWORD=hunter22", "DB_PASSWORD={{SECRETS_ASSIGNMENT}}"),
        ("export API_KEY='abc123def456'", "export API_KEY='{{SECRETS_ASSIGNMENT}}'"),
        ('{"client_secret": "s3cr3tvalue"}', '{"client_secret": "{{SECRETS_ASSIGNMENT}}"}'),
        ("password: hunter22\nuser: bob", "password: {{SECRETS_ASSIGNMENT}}\nuser: bob"),
        ("Authorization: Bearer abcdef123456", "Authorization: Bearer {{SECRETS_ASSIGNMENT}}"),
        ("ACCESS_KEY = s3cr3t!@#", "ACCESS_KEY = {{SECRETS_ASSIGNMENT}}"),
        ('{\\"apiKey\\": \\"abc123def456\\"}', '{\\"apiKey\\": \\"{{SECRETS_ASSIGNMENT}}\\"}'),
        ("SLACK_TOKEN=abcdefgh123 next", "SLACK_TOKEN={{SECRETS_ASSIGNMENT}} next"),
        ("my_credentials=abc:def:ghi", "my_credentials={{SECRETS_ASSIGNMENT}}"),
    ],
)
def test_assignment_keeps_key(text: str, expected: str) -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    assert s.clean(text) == expected
    assert s.clean(expected) == expected


def test_assignment_span_is_value_only() -> None:
    text = "DB_PASSWORD=hunter22"
    m = Scrubber(detectors=["secrets_assignment"]).scan(text)
    assert len(m) == 1
    assert (m[0].start, m[0].end, m[0].value) == (12, 20, "hunter22")


@pytest.mark.parametrize(
    "text",
    [
        "PASSWORD=******",
        "PASSWORD=xxxxxxxx",
        "PASSWORD=XXXX-XXXX",
        "PASSWORD=<your-password>",
        "PASSWORD=${DB_PASSWORD}",
        "PASSWORD=$DB_PASSWORD",
        "PASSWORD=%DB_PASSWORD%",
        "password: null",
        "password: None",
        "auth_enabled: true",
        "auth_enabled: false",
        "PASSWORD=changeme",
        "PASSWORD=REDACTED",
        "PASSWORD={{SECRETS_ASSIGNMENT}}",
        "PASSWORD=aaaaaaaa",
        "password = os.environ['DB']",
        "password = os.environ.get('DB')",
        "token = getenv('TOKEN')",
        "const apiKey = process.env.API_KEY",
        "password = request.json[key]",
        "password={password}",
        "PASSWORD=short",
        "PWD=/home/user/project",
        "OLDPWD=/home/user",
        '"input_tokens": 1234567',
        "author: Jane_Doe_Writer",
        "tokenizer: cl100k_base",
    ],
)
def test_assignment_rejects_placeholders(text: str) -> None:
    assert Scrubber(detectors=["secrets_assignment"]).clean(text) == text


def test_assignment_stable_tokens() -> None:
    s = Scrubber(detectors=["secrets_assignment"], stable_tokens=True)
    out = s.clean("A_TOKEN=Value1234 B_TOKEN=value1234 C_TOKEN=Value1234")
    assert out == (
        "A_TOKEN={{SECRETS_ASSIGNMENT_1}} B_TOKEN={{SECRETS_ASSIGNMENT_2}} "
        "C_TOKEN={{SECRETS_ASSIGNMENT_1}}"
    )


def test_all_secrets_together() -> None:
    s = Scrubber(detectors=list(SECRET_DETECTORS))
    text = (
        f"aws {AWS}\ngh {GHP}\nopenai {OPENAI}\nurl postgres://app:hunter2@db/x\n"
        f"jwt {JWT}\nDB_PASSWORD=hunter22\n{PEM}\n"
    )
    names = [m.name for m in s.scan(text) if m.valid]
    assert names == [
        "secrets_aws_access_key",
        "secrets_github_token",
        "secrets_openai_key",
        "secrets_url_credentials",
        "secrets_jwt",
        "secrets_assignment",
        "secrets_private_key",
    ]


# ---------------------------------------------------------------------------
# Opt-in contract and presets
# ---------------------------------------------------------------------------


def test_secrets_not_in_default_set() -> None:
    assert not [d.name for d in get_detectors() if d.region == "secrets"]
    assert not [d.name for d in Scrubber()._detectors if d.name.startswith("secrets_")]


def test_default_scan_unchanged_on_mixed_sample() -> None:
    text = (
        f"email alice@example.com IBAN GB29NWBK60161331926819 key {AWS} "
        "DB_PASSWORD=hunter22 postgres://u:hunter2@db/x"
    )
    assert [m.name for m in scan(text) if m.valid] == ["intl_email", "intl_iban"]


def test_presets_match_registry() -> None:
    reg = get_registry()
    expected = tuple(sorted(n for n, d in reg.items() if d.region == "secrets"))
    assert expected == SECRET_DETECTORS
    for name in SECRET_DETECTORS:
        d = reg[name]
        assert d.default_enabled is False
        assert d.feasibility == "high"
        assert d.token == name.upper()


# ---------------------------------------------------------------------------
# ReDoS smoke test
# ---------------------------------------------------------------------------

ADVERSARIAL = [
    "-----BEGIN RSA PRIVATE KEY-----" + "A" * 50000,
    "-----BEGIN RSA PRIVATE KEY-----\n" * 1600,
    "sk-" + "a" * 50000,
    "sk-ant-api03-" + "a" * 50000,
    "eyJ" + "a" * 50000,
    "eyJaaaaa.eyJ" + "a" * 50000,
    "ghp_" + "a" * 50000,
    "glpat-" + "a" * 50000,
    "xoxb-" + "a" * 50000,
    "AKIA" + "A" * 50000,
    "AIza" + "a" * 50000,
    "sk_live_" + "a" * 50000,
    "https://hooks.slack.com/services/T" + "A" * 50000,
    "postgres://" + "a" * 50000,
    "postgres://a:" + "b" * 50000,
    "://a:b" * 8000,
    "PASSWORD=" + "a" * 50000,
    "password" * 6000,
    "password " * 6000,
    "x_password_x_" * 4000,
    "a" * 50000,
]


@pytest.mark.parametrize("text", ADVERSARIAL, ids=lambda t: t[:20])
def test_secrets_redos_smoke(text: str) -> None:
    s = Scrubber(detectors=list(SECRET_DETECTORS))
    t0 = time.perf_counter()
    s.clean(text)
    assert time.perf_counter() - t0 < 1.0


def test_url_credentials_stable_tokens() -> None:
    s = Scrubber(detectors=["secrets_url_credentials"], stable_tokens=True)
    out = s.clean("a://u:Pw1@h b://u:pw1@h c://u:Pw1@h")
    assert out == (
        "a://{{SECRETS_URL_CREDENTIALS_1}}@h b://{{SECRETS_URL_CREDENTIALS_2}}@h "
        "c://{{SECRETS_URL_CREDENTIALS_1}}@h"
    )
