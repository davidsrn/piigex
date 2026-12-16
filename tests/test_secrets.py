from __future__ import annotations

import base64
import json
import re
import time

import pytest

from piigex import Scrubber, scan
from piigex.detectors import get_detectors, get_registry
from piigex.detectors.secrets._keys import is_secret_key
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
        "PASSWORD=abc",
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
    'password="' + "a" * 50000,
    "password='" + "\\'" * 25000,
    'password: "x" ' * 4000,
    "pass_pass_pass=" * 3000,
    "-----BEGIN RSA PRIVATE KEY-----" + "\nAAAA" * 10000,
    "-----BEGIN RSA PRIVATE KEY-----\\n" * 1600,
    "-----BEGIN PGP PRIVATE KEY BLOCK-----\n" + "A" * 50000,
    "a://b:" + "c@" * 25000,
    "://:" + "@" * 50000,
    "DB_PASS" + "\u200b" * 50000 + "WORD=hunter22",
    "password\u200b=" * 5000,
    "password\uff1d" * 5000,
    "password\u00a0=\u00a0" * 5000,
]


@pytest.mark.parametrize("text", ADVERSARIAL, ids=lambda t: t[:20])
def test_secrets_redos_smoke(text: str) -> None:
    s = Scrubber(detectors=list(SECRET_DETECTORS))
    t0 = time.thread_time()
    s.clean(text)
    assert time.thread_time() - t0 < 1.0


def test_url_credentials_stable_tokens() -> None:
    s = Scrubber(detectors=["secrets_url_credentials"], stable_tokens=True)
    out = s.clean("a://u:Pw1@h b://u:pw1@h c://u:Pw1@h")
    assert out == (
        "a://{{SECRETS_URL_CREDENTIALS_1}}@h b://{{SECRETS_URL_CREDENTIALS_2}}@h "
        "c://{{SECRETS_URL_CREDENTIALS_1}}@h"
    )


# ---------------------------------------------------------------------------
# Fix round 1
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text,expected",
    [
        ("DB_PASSWORD=Xy7(k2!Lm9q", "DB_PASSWORD={{SECRETS_ASSIGNMENT}}"),
        ("DB_PASSWORD=Ab3[k2]Lm9q", "DB_PASSWORD={{SECRETS_ASSIGNMENT}}"),
    ],
)
def test_assignment_keeps_passwords_with_brackets(text: str, expected: str) -> None:
    assert Scrubber(detectors=["secrets_assignment"]).clean(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "password = get_secret('db')",
        "password = vault.read('db')",
        "token = secrets.get('gh')",
        "token = config.tokens['gh']",
        "api_key = ENV['API_KEY']",
        "api_key = System.getenv('API_KEY')",
        "secret = os.getenv('S')",
        "secret = import.meta.env.VITE_SECRET",
    ],
)
def test_assignment_rejects_code_shapes(text: str) -> None:
    assert Scrubber(detectors=["secrets_assignment"]).clean(text) == text


@pytest.mark.parametrize(
    "text,expected",
    [
        ("DB_PASS=hunter22", "DB_PASS={{SECRETS_ASSIGNMENT}}"),
        ("SMTP_PASS: hunter22", "SMTP_PASS: {{SECRETS_ASSIGNMENT}}"),
        ("redisPass=hunter22", "redisPass={{SECRETS_ASSIGNMENT}}"),
        ("passPhrase=hunter22", "passPhrase={{SECRETS_ASSIGNMENT}}"),
        ("mysql --pass=hunter22", "mysql --pass={{SECRETS_ASSIGNMENT}}"),
    ],
)
def test_assignment_pass_segment(text: str, expected: str) -> None:
    assert Scrubber(detectors=["secrets_assignment"]).clean(text) == expected


@pytest.mark.parametrize(
    "text",
    ["passport=X1234567", "bypass=enabled1", "compass=north123", "PASSENGER=jane_doe", "DBPass=x"],
)
def test_assignment_pass_inside_word_ignored(text: str) -> None:
    assert Scrubber(detectors=["secrets_assignment"]).clean(text) == text


@pytest.mark.parametrize(
    "name,expected",
    [
        ("DB_PASS", True),
        ("redisPass", True),
        ("client_secret", True),
        ("apiKey", True),
        ("Authorization", True),
        ("passport", False),
        ("bypass", False),
        ("PASSENGER", False),
        ("author", False),
        ("max_tokens", False),
        ("PWD", False),
        ("OLDPWD", False),
        ("username", False),
    ],
)
def test_is_secret_key(name: str, expected: bool) -> None:
    assert is_secret_key(name) is expected


@pytest.mark.parametrize(
    "text,expected",
    [
        ("redis://:hunter22@localhost:6379", "redis://{{SECRETS_URL_CREDENTIALS}}@localhost:6379"),
        ("postgres://bob:p@ss1234@db/x", "postgres://{{SECRETS_URL_CREDENTIALS}}@db/x"),
        ("https://u:pw1@h?next=a@b", "https://{{SECRETS_URL_CREDENTIALS}}@h?next=a@b"),
    ],
)
def test_url_credentials_empty_user_and_at_sign(text: str, expected: str) -> None:
    assert Scrubber(detectors=["secrets_url_credentials"]).clean(text) == expected


def test_url_credentials_query_at_sign_not_credentials() -> None:
    text = "https://host:8080?email=a@b.com"
    assert Scrubber(detectors=["secrets_url_credentials"]).clean(text) == text


@pytest.mark.parametrize(
    "text,expected",
    [
        (
            'password = "correct horse battery staple"',
            'password = "{{SECRETS_ASSIGNMENT}}"',
        ),
        ("secret: 'two words'", "secret: '{{SECRETS_ASSIGNMENT}}'"),
        ('token = "a\\"b c d"', 'token = "{{SECRETS_ASSIGNMENT}}"'),
        (
            '{\\"password\\": \\"my pass phrase\\"}',
            '{\\"password\\": \\"{{SECRETS_ASSIGNMENT}}\\"}',
        ),
        ('password: "ab", user: "x"', 'password: "ab", user: "x"'),
        ('password = "unterminated\nnext"', 'password = "{{SECRETS_ASSIGNMENT}}\nnext"'),
    ],
)
def test_assignment_quoted_value_runs_to_closing_quote(text: str, expected: str) -> None:
    assert Scrubber(detectors=["secrets_assignment"]).clean(text) == expected


@pytest.mark.parametrize(
    "text,expected",
    [
        ("PIN_PASSWORD=abcd", "PIN_PASSWORD={{SECRETS_ASSIGNMENT}}"),
        ("'password' => 'hunter22'", "'password' => '{{SECRETS_ASSIGNMENT}}'"),
        (':password => "hunter22"', ':password => "{{SECRETS_ASSIGNMENT}}"'),
        ('password := "hunter22"', 'password := "{{SECRETS_ASSIGNMENT}}"'),
    ],
)
def test_assignment_short_values_and_arrows(text: str, expected: str) -> None:
    assert Scrubber(detectors=["secrets_assignment"]).clean(text) == expected


@pytest.mark.parametrize("text", ["password=abc", "password: true", "token: null", "pwd=none"])
def test_assignment_short_placeholders_kept(text: str) -> None:
    assert Scrubber(detectors=["secrets_assignment"]).clean(text) == text


def test_clean_json_key_aware() -> None:
    s = Scrubber(detectors=["secrets_assignment", "intl_email"])
    obj = {
        "db": {"password": "hunter 22", "user": "bob", "apiKey": "changeme"},
        "env": [{"GITHUB_TOKEN": "abcd"}],
        "mail": "alice@example.com",
        "auth": {"token": "Xy7(k2!Lm9q"},
        "passport": "X1234567",
    }
    assert s.clean_json(obj) == {
        "db": {"password": "{{SECRETS_ASSIGNMENT}}", "user": "bob", "apiKey": "changeme"},
        "env": [{"GITHUB_TOKEN": "{{SECRETS_ASSIGNMENT}}"}],
        "mail": "{{EMAIL}}",
        "auth": {"token": "{{SECRETS_ASSIGNMENT}}"},
        "passport": "X1234567",
    }


def test_scan_json_key_aware() -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    matches = s.scan_json({"db": {"password": "hunter 22", "apiKey": "abc"}})
    assert [(m.name, m.path, m.value, m.valid) for m in matches] == [
        ("secrets_assignment", "db.password", "hunter 22", True),
        ("secrets_assignment", "db.apiKey", "abc", True),
    ]


def test_json_key_aware_stable_tokens_and_validate_false() -> None:
    s = Scrubber(detectors=["secrets_assignment"], stable_tokens=True)
    assert s.clean_json({"password": "hunter 22"}) == {"password": "{{SECRETS_ASSIGNMENT_1}}"}
    s2 = Scrubber(detectors=["secrets_assignment"], validate=False)
    assert s2.clean_json({"password": "changeme"}) == {"password": "{{SECRETS_ASSIGNMENT}}"}


def test_json_key_aware_needs_assignment_detector() -> None:
    s = Scrubber(detectors=["intl_email"])
    assert s.clean_json({"password": "hunter 22"}) == {"password": "hunter 22"}
    assert Scrubber().clean_json({"password": "hunter 22"}) == {"password": "hunter 22"}


PGP_BODY = "Version: GnuPG v2 (GNU/Linux)\n\nlQOYBF" + "A1b2C3d4" * 10 + "\n=Ab12"
PGP = f"-----BEGIN PGP PRIVATE KEY BLOCK-----\n{PGP_BODY}\n-----END PGP PRIVATE KEY BLOCK-----"
B64_LINE = "MIIEowIBAAKCAQEA" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2Yz3Ab4Cd5Ef6"


def test_private_key_pgp_block() -> None:
    s = Scrubber(detectors=["secrets_private_key"])
    assert s.clean(f"key:\n{PGP}\ndone") == "key:\n{{SECRETS_PRIVATE_KEY}}\ndone"
    mixed = PGP.replace("END PGP PRIVATE KEY BLOCK", "END PGP PRIVATE KEY")
    assert s.clean(mixed) == mixed


@pytest.mark.parametrize("nl", ["\n", "\\n", "\r\n"])
def test_private_key_truncated(nl: str) -> None:
    s = Scrubber(detectors=["secrets_private_key"])
    head = "-----BEGIN RSA PRIVATE KEY-----"
    text = f"{head}{nl}{B64_LINE}{nl}{B64_LINE}{nl}and then the paste stopped"
    out = s.clean(text)
    assert out == f"{{{{SECRETS_PRIVATE_KEY}}}}{nl}and then the paste stopped"


def test_private_key_truncated_too_short_kept() -> None:
    s = Scrubber(detectors=["secrets_private_key"])
    text = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nthat is all"
    assert s.clean(text) == text


# ---------------------------------------------------------------------------
# Fix round 2
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value", ["Summer(2024)!", "Welcome(1)", "Xyz(k2!Lm9q", "Ab3[k2]Lm9q", "Welcome(1);"]
)
def test_assignment_passwords_with_parens_redacted(value: str) -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    assert s.clean(f"DB_PASSWORD={value}") == "DB_PASSWORD={{SECRETS_ASSIGNMENT}}"
    assert s.clean(f'DB_PASSWORD="{value}"') == 'DB_PASSWORD="{{SECRETS_ASSIGNMENT}}"'


@pytest.mark.parametrize(
    "text",
    [
        "password = get_password()",
        "password = get_password();",
        'password = os.getenv("X")',
        'password = os.environ["X"]',
        "password = request.json[key]",
        "password = process.env.X",
        "password = config.password",
        "password = settings.DB_PASSWORD,",
    ],
)
def test_assignment_code_shapes_skipped(text: str) -> None:
    assert Scrubber(detectors=["secrets_assignment"]).clean(text) == text


@pytest.mark.parametrize(
    "value", ["Summer(2024)!", "get_password()", "os.environ['X']", "abc", "a b c", "12"]
)
def test_json_credential_key_redacts_any_real_value(value: str) -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    assert s.clean_json({"password": value}) == {"password": "{{SECRETS_ASSIGNMENT}}"}


@pytest.mark.parametrize(
    "value",
    [
        "${DB_PASS}",
        "{{SECRETS_ASSIGNMENT}}",
        "<password>",
        "%(password)s",
        "$DB_PASS",
        "",
        "  ",
        "***",
        "xxxx",
        "XXXX-XXXX",
        "changeme",
        "null",
    ],
)
def test_json_credential_key_keeps_pure_placeholders(value: str) -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    assert s.clean_json({"password": value}) == {"password": value}


def test_partial_overlap_leaves_no_value_chars() -> None:
    s = Scrubber(detectors=["secrets_assignment", "intl_credit_card"])
    out = s.clean("password=Secr3t4242 4242 4242 4242")
    assert out == "password={{SECRETS_ASSIGNMENT}}{{CREDIT_CARD}}"
    assert "Secr3t" not in out


def test_long_values_and_keys() -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    v4096 = "a1" * 2048
    assert s.clean(f"DB_PASSWORD={v4096}") == "DB_PASSWORD={{SECRETS_ASSIGNMENT}}"
    assert s.clean(f'DB_PASSWORD="{v4096}"') == 'DB_PASSWORD="{{SECRETS_ASSIGNMENT}}"'
    too_long = "a1" * 2049  # documented limit: values over 4096 characters are not matched
    assert s.clean(f"DB_PASSWORD={too_long}") == f"DB_PASSWORD={too_long}"
    key = "A" * 120 + "_PASSWORD"
    assert s.clean(f"{key}=hunter22") == f"{key}={{{{SECRETS_ASSIGNMENT}}}}"


@pytest.mark.parametrize(
    "text",
    [
        "secretary: Jane Smith",
        "secretariat=abcdef12",
        "token_count: 4096",
        "tokenCount=12345",
        "TOKEN_LIMIT=10000",
        "password_max_length: 128",
        "auth_type: basic123",
        "token_ttl=3600000",
        "TOKEN_EXPIRES=2026-01-01",
        "SECRET_URL=https://example.com/a",
        "spinner=loading1",
        "pinned: always",
    ],
)
def test_assignment_non_secret_keys_ignored(text: str) -> None:
    assert Scrubber(detectors=["secrets_assignment"]).clean(text) == text


@pytest.mark.parametrize(
    "key",
    [
        "token_id",
        "aws_secret_key_id",
        "PIN",
        "card_pin",
        "pinCode",
        "passwords",
        "DBPass",
        "password2",
        "accessToken",
        "Authorization",
        "client_secrets",
    ],
)
def test_assignment_secret_keys_still_matched(key: str) -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    assert s.clean(f"{key}=hunter22") == f"{key}={{{{SECRETS_ASSIGNMENT}}}}"
    assert is_secret_key(key)


@pytest.mark.parametrize(
    "key",
    [
        "secretary",
        "secretariat",
        "token_count",
        "tokenCount",
        "TOKEN_LIMIT",
        "auth_type",
        "token_ttl",
        "SECRET_URL",
        "spinner",
        "max_tokens",
        "passport",
        "author",
    ],
)
def test_is_secret_key_rejects_non_secret_keys(key: str) -> None:
    assert not is_secret_key(key)


def test_url_credentials_still_found_under_url_key() -> None:
    s = Scrubber(detectors=list(SECRET_DETECTORS))
    out = s.clean("SECRET_URL=postgres://app:hunter2@db/x")
    assert out == "SECRET_URL=postgres://{{SECRETS_URL_CREDENTIALS}}@db/x"


def test_json_lists_and_numbers_under_credential_key() -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    obj = {
        "passwords": ["hunter22", "abc12345", "${X}", {"note": "hi"}],
        "pin": 1234,
        "card_pin": -98765,
        "short_pin": 123,
        "pin_enabled": True,
        "max_tokens": 4096,
        "secret_ratio": 1.5,
    }
    assert s.clean_json(obj) == {
        "passwords": ["{{SECRETS_ASSIGNMENT}}", "{{SECRETS_ASSIGNMENT}}", "${X}", {"note": "hi"}],
        "pin": "{{SECRETS_ASSIGNMENT}}",
        "card_pin": "{{SECRETS_ASSIGNMENT}}",
        "short_pin": 123,
        "pin_enabled": True,
        "max_tokens": 4096,
        "secret_ratio": 1.5,
    }
    assert s.clean_json({"tokens_list": ("a", "b")}) == {"tokens_list": ("a", "b")}
    assert s.clean_json({"secrets": ("hunter22",)}) == {"secrets": ("{{SECRETS_ASSIGNMENT}}",)}


def test_scan_json_lists_and_numbers() -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    matches = s.scan_json({"passwords": ["hunter22", "${X}"], "pin": 4321})
    assert [(m.path, m.value) for m in matches] == [("passwords[0]", "hunter22"), ("pin", "4321")]


def test_numbers_untouched_without_assignment_detector() -> None:
    assert Scrubber().clean_json({"pin": 1234}) == {"pin": 1234}


def test_presets_exports_is_secret_key() -> None:
    import piigex.presets as presets

    assert presets.is_secret_key is is_secret_key
    assert "is_secret_key" in presets.__all__


def test_nested_assignment_in_rejected_value() -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    text = 'TOKEN="{password=hunter22}"'
    # The "}" closes the "{" opened before the key, so it stays outside (M6.6 R4a).
    assert s.clean(text) == 'TOKEN="{password={{SECRETS_ASSIGNMENT}}}"'
    assert [(m.value, m.valid) for m in s.scan(text)] == [("hunter22", True)]


def test_trailing_backslash_kept_out_of_value() -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    assert s.clean("password=hunter22\\") == "password={{SECRETS_ASSIGNMENT}}\\"


def test_unterminated_quote_runs_to_end_of_line() -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    assert s.clean('password = "hunter 22') == 'password = "{{SECRETS_ASSIGNMENT}}'
    assert s.clean("password = 'hunter 22\r\nx") == "password = '{{SECRETS_ASSIGNMENT}}\r\nx"


# ---------------------------------------------------------------------------
# Engine performance regression (value_group merge must stay near-linear)
# ---------------------------------------------------------------------------

PERF_LOG = "".join(
    f"user{i}@example.com 10.0.{i % 256}.{i // 256 % 256} DB_PASSWORD=hunter{i}\n"
    for i in range(3700)
)


def _timed(s: Scrubber, text: str) -> float:
    t0 = time.perf_counter()
    s.clean(text)
    return time.perf_counter() - t0


def test_perf_log_with_many_assignments() -> None:
    assert len(PERF_LOG) > 200_000
    assert _timed(Scrubber(detectors=["secrets_assignment"]), PERF_LOG) < 3.0
    names = [d.name for d in get_detectors()] + list(SECRET_DETECTORS)
    base = _timed(Scrubber(), PERF_LOG)
    full = _timed(Scrubber(detectors=names), PERF_LOG)
    assert full < 3 * base + 1.0


def test_perf_repeated_secret_keys() -> None:
    s = Scrubber(detectors=list(SECRET_DETECTORS))
    assert _timed(s, "secret: " * 20000) < 3.0


def test_nested_value_inside_redacted_value_without_validation() -> None:
    s = Scrubber(detectors=["secrets_assignment"], validate=False)
    assert s.clean('TOKEN="{password=hunter22}"') == 'TOKEN="{{SECRETS_ASSIGNMENT}}"'


GLUED_KEYS = [
    "PGPASSWORD",
    "DBPASSWORD",
    "MYSQLPASSWORD",
    "REDISPASSWORD",
    "mypassword",
    "userpassword",
    "dbpassword",
    "sslpassword",
    "userpasswd",
    "htpasswd",
    "APITOKEN",
    "GITHUBTOKEN",
    "mytoken",
    "accesstoken",
    "authtoken",
    "refreshtoken",
    "sessiontoken",
    "bearertoken",
    "clientsecret",
    "SECRETKEY",
    "xapikey",
]


@pytest.mark.parametrize("key", GLUED_KEYS)
def test_glued_long_keyword_is_a_key(key: str) -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    assert s.clean(f"{key}=hunter22 psql") == f"{key}={{{{SECRETS_ASSIGNMENT}}}} psql"
    assert is_secret_key(key)


@pytest.mark.parametrize(
    "key",
    [
        "secretary",
        "tokenizer",
        "passport",
        "bypass",
        "spin",
        "pinned",
        "max_tokens",
        "token_count",
        "auth_timeout",
        "token_refresh_interval",
        "auth_port",
        "secret_rotation_days",
        "token_budget",
        "password_policy",
        "auth_method",
        "auth_provider",
        "token_endpoint",
        "pinMode",
    ],
)
def test_non_credential_keys_stay_plain(key: str) -> None:
    assert not is_secret_key(key)


def test_json_descriptor_numbers_stay_numbers() -> None:
    s_json = Scrubber(detectors=["secrets_assignment"]).clean_json(
        {"auth_timeout": 30000, "auth_port": 443123, "pin": 1234}
    )
    assert s_json["auth_timeout"] == 30000
    assert s_json["auth_port"] == 443123
    assert s_json["pin"] == "{{SECRETS_ASSIGNMENT}}"


# ---------------------------------------------------------------------------
# Secrets in typed code (docs/specs/secrets-typed-code.md)
# ---------------------------------------------------------------------------

SA = "{{SECRETS_ASSIGNMENT}}"

TYPED_CODE_REDACTED = [
    ('f(password: str="hunter22")', f'f(password: str="{SA}")'),
    ('password: SecretStr = SecretStr("hunter22")', f'password: SecretStr = SecretStr("{SA}")'),
    ("password: List[str] = ['hunter22']", f"password: {SA} = ['{SA}']"),
    (
        'api_key: str = os.environ["X"] or "sk_live_abc123def456"',
        f'api_key: str = os.environ["X"] or "{SA}"',
    ),
    (
        'const password = prod ? "hunter22" : "devpass1"',
        f'const password = {SA} ? "{SA}" : "{SA}"',
    ),
    ('password = "hunter22" or "fallback1"', f'password = "{SA}" or "{SA}"'),
    ('password = PREFIX + "hunter22"', f'password = {SA} + "{SA}"'),
    ('SECRET_KEY = b"hunter22"', f'SECRET_KEY = b"{SA}"'),
    ('    password: str="hunter22",', f'    password: str="{SA}",'),
    (
        'f(password=os.getenv("A") or "hunter22", user="ana")',
        f'f(password=os.getenv("A") or "{SA}", user="ana")',
    ),
    ('password = os.getenv("PW", "hunter22")', f'password = os.getenv("PW", "{SA}")'),
    ('def login(password: str = "hunter22")', f'def login(password: str = "{SA}")'),
]

TYPED_CODE_UNCHANGED = [
    'password = input("Password: ")',
    'password = getpass("Enter password: ")',
    'api_key = config.get("api_key")',
    'token = request.headers["Authorization"]',
    'token = Token("bearer")',
    'password = SecretStr("changeme")',
    'password: str = ""',
    'password = os.environ["DB_PASSWORD"]',
    "api_key = System.getenv('API_KEY')",
    "token = getenv('TOKEN')",
]


@pytest.mark.parametrize("text,expected", TYPED_CODE_REDACTED)
def test_typed_code_literals_redacted(text: str, expected: str) -> None:
    assert Scrubber(detectors=["secrets_assignment"]).clean(text) == expected


@pytest.mark.parametrize("text", TYPED_CODE_UNCHANGED)
def test_typed_code_unchanged(text: str) -> None:
    assert Scrubber(detectors=["secrets_assignment"]).clean(text) == text


def test_typed_code_base64_padding_output_unchanged() -> None:
    # "=" followed by a closer is not an annotation: the 0.9.0 output stays.
    s = Scrubber(detectors=["secrets_assignment"])
    assert s.clean("f(token: YWJjZGVmZ2hpams=)") == f"f(token: {SA})"


@pytest.mark.parametrize("text,expected", TYPED_CODE_REDACTED)
def test_typed_code_rescan_finds_no_valid_match(text: str, expected: str) -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    assert [m for m in s.scan(expected) if m.valid] == []
    assert s.clean(expected) == expected


@pytest.mark.parametrize("text,expected", TYPED_CODE_REDACTED)
def test_typed_code_transcript(text: str, expected: str) -> None:
    from piigex.transcript.redactor import TranscriptRedactor

    r = TranscriptRedactor(detectors=["secrets_assignment"], secrets=False)
    out = r.redact_text(text, format="text").text
    assert re.sub(r"\{\{([A-Z0-9_]+?)_\d+\}\}", r"{{\1}}", out) == expected


def test_typed_code_scan_values() -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    got = [(m.value, m.valid) for m in s.scan("password: List[str] = ['hunter22']")]
    assert got == [("List[str]", True), ("hunter22", True)]
    got = [m.value for m in s.scan('password = os.getenv("PW", "hunter22")')]
    assert got == ["hunter22"]


@pytest.mark.parametrize(
    "text,expected",
    [
        ('SECRET_KEY = r"hunter22"', f'SECRET_KEY = r"{SA}"'),
        ('SECRET_KEY = rb"hunter22"', f'SECRET_KEY = rb"{SA}"'),
        ('password = f"{user}:hunter22"', f'password = f"{SA}"'),
        ("password = prefix + `hunter22`", f"password = {SA} + `{SA}`"),
        ("password = ['hunter22', 'devpass1']", f"password = ['{SA}', '{SA}']"),
        ('password = ("hunter22")', f'password = ("{SA}")'),
        ('password = a and "hunter22"', f'password = a and "{SA}"'),
        ('password = a ?? "hunter22"', f'password = a ?? "{SA}"'),
        ('password = a || "hunter22"', f'password = a || "{SA}"'),
        ('password = "hunter22" if prod else "devpass1"', f'password = "{SA}" if prod else "{SA}"'),
        ('password = f("hunter22"); x = "devpass1"', f'password = f("{SA}"); x = "devpass1"'),
        ('password = f("hunter22") # "devpass1"', f'password = f("{SA}") # "devpass1"'),
        ('password = f("hunter22") // "devpass1"', f'password = f("{SA}") // "devpass1"'),
        ('f(password=g("hunter22"), x="devpass1")', f'f(password=g("{SA}"), x="devpass1")'),
        ('password = g("ab", "", "changeme")', 'password = g("ab", "", "changeme")'),
    ],
)
def test_typed_code_expression_literals(text: str, expected: str) -> None:
    assert Scrubber(detectors=["secrets_assignment"]).clean(text) == expected


def test_typed_code_nested_and_keys() -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    assert s.clean('password = SecretStr(base64.b64decode("aHVudGVyMjI="))') == (
        f'password = SecretStr(base64.b64decode("{SA}"))'
    )
    assert s.clean('password = os.environ.get("DB_PASSWORD", "hunter22")') == (
        f'password = os.environ.get("DB_PASSWORD", "{SA}")'
    )
    assert s.clean('password = {"user": "ana", "secret": "hunter22"}') == (
        f'password = {{"user": "ana", "secret": "{SA}"}}'
    )
    assert s.clean("password = ENV.fetch('DB_PASSWORD')") == "password = ENV.fetch('DB_PASSWORD')"
    assert s.clean("password = vault.read('secret/db')") == "password = vault.read('secret/db')"
    assert s.clean('password = get_secret("db_password")') == 'password = get_secret("db_password")'
    assert s.clean("token = process.env['API_TOKEN']") == "token = process.env['API_TOKEN']"
    assert s.clean('password = prompt("Your password")') == 'password = prompt("Your password")'


def test_typed_code_keyword_argument_over_redaction() -> None:
    # Accepted over-redaction: a keyword-argument literal in a call is judged.
    s = Scrubber(detectors=["secrets_assignment"])
    text = 'password: SecretStr = Field(..., description="Your password")'
    assert s.clean(text) == f'password: SecretStr = Field(..., description="{SA}")'
    assert s.clean('password = os.getenv(key="DB_PASSWORD")') == (
        f'password = os.getenv(key="{SA}")'
    )


@pytest.mark.parametrize(
    "text,expected",
    [
        ('password = f("hunter22",', f"password = {SA}"),
        ('password = f("hunter22", g(\nx', f"password = {SA}\nx"),
        ('password = f("hunter 22', f"password = {SA}"),
        ('password = b"hunter 22', f"password = {SA}"),
        ('password = ["ab",\r\n', f"password = {SA}\r\n"),
    ],
)
def test_typed_code_fails_closed(text: str, expected: str) -> None:
    assert Scrubber(detectors=["secrets_assignment"]).clean(text) == expected


def test_typed_code_fails_closed_at_cap() -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    text = 'password = f("hunter22", ' + "a, " * 2000 + "b)"
    out = s.clean(text)
    assert "hunter22" not in out
    assert out.startswith(f"password = {SA}")


def test_typed_code_multiline_leak_is_documented() -> None:
    # Accepted leak: literals on the lines after an open bracket are not read.
    s = Scrubber(detectors=["secrets_assignment"])
    text = 'api_key: SecretStr = Field(\n    default="hunter22",\n)'
    assert s.clean(text) == text


@pytest.mark.parametrize(
    "text,expected",
    [
        ("f(password: Optional[str]=None)", "f(password: Optional[str]=None)"),
        ("f(password: str=SecretStr('hunter22'))", f"f(password: str=SecretStr('{SA}'))"),
        ("f(password: PasswordStr=hunter22)", f"f(password: {SA}={SA})"),
        ("password: abc=def123", f"password: {SA}"),
        ("token: abc==", f"token: {SA}"),
        ("f(token: abc=, x)", f"f(token: {SA} x)"),
        ('password: str="hunter22"', f'password: str="{SA}"'),
        ("password: str=b'hunter22'", f"password: str=b'{SA}'"),
    ],
)
def test_typed_code_annotation_without_spaces(text: str, expected: str) -> None:
    assert Scrubber(detectors=["secrets_assignment"]).clean(text) == expected


@pytest.mark.parametrize(
    "text,expected",
    [
        ("the password: isn't set", "the password: isn't set"),
        ("password: it's in the vault", "password: it's in the vault"),
        ('TOKEN="{password=hunter22}"', f'TOKEN="{{password={SA}}}"'),
        ("const token = await getToken();", f"const token = {SA} getToken();"),
        (
            'The password: hunter22 was in "quotes" later',
            f'The password: {SA} was in "quotes" later',
        ),
        ('password: hunter22 is "wrong" now', f'password: {SA} is "{SA}" now'),
        ('password: hunter22 - see "docs"', f'password: {SA} - see "docs"'),
        ('the password: hunter22 or "other one"', f'the password: {SA} or "{SA}"'),
        ('I set password: "hunter22" (see docs)', f'I set password: "{SA}" (see docs)'),
    ],
)
def test_typed_code_prose_and_r4_kept(text: str, expected: str) -> None:
    assert Scrubber(detectors=["secrets_assignment"]).clean(text) == expected


def test_typed_code_literal_past_the_cap_of_an_earlier_key() -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    out = s.clean("secret: " * 600 + 'f("hunter22")')
    assert "hunter22" not in out


def test_typed_code_inner_key_still_found() -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    out = s.clean('TOKEN=f(password=abc123def,"ab")')
    assert "abc123def" not in out


# One shape per mechanism: annotation without spaces, a lookup call with a
# default, a subscript key with "or", a ternary, a prefixed literal.
TYPED_CODE_SHAPES = [
    'f(password: str="hunter22") ',
    'password = os.getenv("PW", "hunter22"); ',
    'api_key: str = os.environ["X"] or "sk_live_abc123def456"; ',
    'password = prod ? "hunter22" : "devpass1"; ',
    'SECRET_KEY = b"hunter22" ',
]


@pytest.mark.parametrize("shape", TYPED_CODE_SHAPES, ids=lambda t: t[:24])
def test_typed_code_cost_is_linear(shape: str) -> None:
    from _timing import cpu_per_call

    s = Scrubber(detectors=["secrets_assignment"])
    n = 5000
    small = min(cpu_per_call(s.scan, shape * n) for _ in range(3))
    large = min(cpu_per_call(s.scan, shape * (4 * n)) for _ in range(3))
    assert large < 7 * small, f"{large:.3f}s against {small:.3f}s"


# Review round 1 (spec rule 7): a bare word at the value start keeps its 0.9.0
# output, literals before a break into prose are judged, and a mismatched closer
# or a bracket open at the cap fails closed.
RULE7_ROWS = [
    ('password: hunter22 / user: "ana"', f'password: {SA} / user: "ana"', ["hunter22"]),
    ('password: hunter22 -> "new pass"', f'password: {SA} -> "{SA}"', ["hunter22"]),
    ('password: hunter22 for "admin"', f'password: {SA} for "{SA}"', ["hunter22"]),
    ('password: hunter22 as "root"', f'password: {SA} as "{SA}"', ["hunter22"]),
    ('password: hunter22 ? "yes"', f'password: {SA} ? "yes"', ["hunter22"]),
    ('password: hunter22 ?? "fallback1"', f'password: {SA} ?? "{SA}"', ["hunter22"]),
    ('password: hunter22 || "fallback1"', f'password: {SA} || "{SA}"', ["hunter22"]),
    ('password: hunter22 > "file.txt"', f'password: {SA} > "{SA}"', ["hunter22"]),
    ('password: hunter22 * "x"', f'password: {SA} * "x"', ["hunter22"]),
    ('password: hunter22! "x"', f'password: {SA} "x"', ["hunter22!"]),
    ('password: hunter22:"x"', f'password: {SA}"x"', ["hunter22:"]),
    ('password: hunter22{"x"}', f'password: {SA}"x"}}', ["hunter22{"]),
    ('password: P@ssw0rd! + "x"', f'password: {SA} + "x"', ["P@ssw0rd!"]),
    ('password: s3cr3t+pass + "x"', f'password: {SA} + "x"', ["s3cr3t+pass"]),
    ('password: pa$$word + "x"', f'password: {SA} + "x"', ["pa$$word"]),
    ('password = hunter22 + "suffix99"', f'password = {SA} + "{SA}"', ["hunter22", "suffix99"]),
    (
        'password = os.getenv("PW") or "hunter22" for local dev',
        f'password = os.getenv("PW") or "{SA}" for local dev',
        ["hunter22"],
    ),
    (
        'password: "hunter22" or "abcd5678" (I forget which)',
        f'password: "{SA}" or "{SA}" (I forget which)',
        ["hunter22", "abcd5678"],
    ),
    (
        'api_key = "sk_live_abc123def456" + suffix if prod else "abcd5678" (prod only)',
        f'api_key = "{SA}" + suffix if prod else "{SA}" (prod only)',
        ["sk_live_abc123def456", "abcd5678"],
    ),
    ('password = f("a"] "hunter22")', f"password = {SA}", ["hunter22"]),
]


@pytest.mark.parametrize("text,expected,secrets", RULE7_ROWS, ids=lambda t: str(t)[:32])
def test_rule7_no_regression(text: str, expected: str, secrets: list[str]) -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    out = s.clean(text)
    assert out == expected
    for secret in secrets:
        assert secret not in out


def test_rule7_bracket_open_at_cap_without_quote() -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    text = "password = f(" + "a, " * 2000 + "b)"
    out = s.clean(text)
    assert out.startswith(f"password = {SA}")
    assert len(out) <= len(text) - 4096 + len(SA)


def test_rule7_mismatched_closer_runs_to_line_end() -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    assert s.clean('password = f("a"] "hunter22")\nuser = ana') == f"password = {SA}\nuser = ana"


def test_rule7_hook_crash_with_only_empty_groups(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_args: object) -> list[tuple[int, int, bool, bool]]:
        raise RuntimeError("hook failed")

    monkeypatch.setattr(type(get_registry()["secrets_assignment"]), "_value_spans", boom)
    s = Scrubber(detectors=["secrets_assignment"])
    assert s.clean('password = ("hunter22")\nx') == f"password = {SA}\nx"


# Review round 2 (spec rule 8): a read that breaks into prose ends at the item
# that broke it, so a secret key after it is read on its own.
RULE8_ROWS = [
    (
        'Use password: "hunter22" with api_key = os.getenv("K") or "sk_live_abc123def456"',
        f'Use password: "{SA}" with api_key = os.getenv("K") or "{SA}"',
        'api_key = os.getenv("K") or "sk_live_abc123def456"',
    ),
    (
        'password: hunter22 token = SecretStr("abcd5678efgh")',
        f'password: {SA} token = SecretStr("{SA}")',
        'token = SecretStr("abcd5678efgh")',
    ),
    (
        'password = "hunter22" token = os.getenv("T") or "abcd5678efgh"',
        f'password = "{SA}" token = os.getenv("T") or "{SA}"',
        'token = os.getenv("T") or "abcd5678efgh"',
    ),
    (
        'password: see below. token = os.getenv("T") or "abcd5678efgh"',
        f'password: see below. token = os.getenv("T") or "{SA}"',
        'token = os.getenv("T") or "abcd5678efgh"',
    ),
    (
        'password: hunter22 then token: PREFIX + "abcd5678efgh"',
        f'password: {SA} then token: {SA} + "{SA}"',
        'token: PREFIX + "abcd5678efgh"',
    ),
    (
        'password = a + "hunter22" token = b + "abcd5678efgh"',
        f'password = a + "{SA}" token = b + "{SA}"',
        'token = b + "abcd5678efgh"',
    ),
    (
        'PASSWORD="hunter22" TOKEN=PREFIX+"abcd5678efgh"',
        f'PASSWORD="{SA}" TOKEN={SA}"{SA}"',
        'TOKEN=PREFIX+"abcd5678efgh"',
    ),
]


@pytest.mark.parametrize("text,expected,alone", RULE8_ROWS, ids=lambda t: str(t)[:32])
def test_rule8_key_after_prose_is_read_on_its_own(text: str, expected: str, alone: str) -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    assert s.clean(text) == expected
    assert expected.endswith(s.clean(alone))


@pytest.mark.parametrize(
    "text,expected",
    [
        ('password: hunter22[0] + "abcd5678"', f'password: {SA} + "{SA}"'),
        ('password = cfg["db"] + "abcd5678"', f'password = cfg["db"] + "{SA}"'),
        ('password = cfg.prefix + "abcd5678"', f'password = {SA} + "{SA}"'),
    ],
)
def test_rule7_bare_word_with_subscript(text: str, expected: str) -> None:
    assert Scrubber(detectors=["secrets_assignment"]).clean(text) == expected


@pytest.mark.parametrize("word", ["or", "and", "else"])
def test_operator_word_across_the_read_chunk_edge(word: str) -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    body = ("ab " + word + " ") * 70
    for pad in range(12):
        text = "password = " + "x" * pad + " " + word + " " + body + '"hunter22"'
        assert "hunter22" not in s.clean(text), pad
