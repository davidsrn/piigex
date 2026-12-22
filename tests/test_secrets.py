from __future__ import annotations

import base64
import json
import re
import time

import pytest

from piigex import Scrubber, TranscriptRedactor, scan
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
BODY20 = "Ab1Cd2Ef3Gh4Ij5Kl6Mn"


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
    ("secrets_github_token", "ghs_" + "1234567_" + JWT),
    ("secrets_github_token", "ghu_" + "1234567_" + JWT),
    ("secrets_github_token", "ghs_" + "1234567_" + JWT.rsplit(".", 2)[0]),  # cut off
    ("secrets_gitlab_token", "glrtr-" + BODY20),
    ("secrets_gitlab_token", "glcbt-" + "64_" + BODY20),
    ("secrets_gitlab_token", "glcbt-" + JWT),
    ("secrets_gitlab_token", "glagent-" + BODY20 * 2 + "Ab1Cd2Ef3G"),
    ("secrets_gitlab_token", "gloas-" + BODY20 * 3 + "Ab1C"),
    ("secrets_gitlab_token", "glimt-" + BODY20.lower()),
    ("secrets_gitlab_token", "glpat-" + BODY20 + "Op7Qr8_.0a1b2c3d4"),
    ("secrets_gitlab_token", "glpat-" + BODY20 + "Op7Qr8_.01.0a1b2c3d4"),
    ("secrets_gitlab_token", "gliamrt-" + "A1" * 21 + "x." + "B2" * 21 + "y"),
    ("secrets_slack_token", "xoxc-" + "1234567890-1234567890-abcdef0123456789"),
    ("secrets_slack_token", "xoxd-" + "Ab1Cd2%2BEf3Gh4%2FIj5Kl6%3D%3D"),
    ("secrets_slack_token", "xoxd-" + "Ab1Cd2+Ef3Gh4/Ij5Kl6=="),
    ("secrets_slack_token", "xoxe-" + "1-" + BODY20),
    ("secrets_slack_token", "xoxe.xoxp-" + "1-" + BODY20),
    ("secrets_slack_token", "xapp-" + "1-A0123ABCD-1234567890-abcdef0123456789"),
    ("secrets_stripe_key", "whsec_" + BODY20 + "Op7Qr8St9Uv0"),
    ("secrets_stripe_key", "whsec_" + BODY20 + "Op7Qr8/t9Uv0="),
    ("secrets_anthropic_key", "sk-ant-ort01-" + BODY20),
    ("secrets_anthropic_key", "sk-ant-sid01-" + BODY20 + "-_x"),
    ("secrets_anthropic_key", "sk-ant-new02-" + BODY20),
    ("secrets_vendor_token", "hf_" + "AbCdEfGhIjKlMnOpQrStUvWxYzAbCdEfGh"),
    ("secrets_vendor_token", "npm_" + ALNUM36),
    ("secrets_vendor_token", "pypi-AgEIcHlwaS5vcmc" + "Ab1_Cd2-" * 8),
    ("secrets_vendor_token", "gsk_" + ALNUM36 + "Ab1Cd2Ef3Gh4Ij5K"),
    ("secrets_vendor_token", "xai-" + BODY20 * 4),
    ("secrets_vendor_token", "pplx-" + BODY20 * 2 + "Ab1Cd2Ef"),
    ("secrets_vendor_token", "r8_" + ALNUM36 + "a"),
    ("secrets_vendor_token", "SG." + BODY20 + "Op." + BODY20 * 2 + "-_x"),
    ("secrets_vendor_token", "hvs." + BODY20 + "Op7Q"),
    ("secrets_vendor_token", "hvs." + BODY20 + "Op7Q.Ab1Cd"),
    ("secrets_vendor_token", "hvb." + "AAAAAQ" + BODY20 * 7),
    ("secrets_vendor_token", "dop_v1_" + "0123456789abcdef" * 4),
    ("secrets_vendor_token", "dor_v1_" + "0123456789abcdef" * 4),
    ("secrets_vendor_token", "dapi" + "0123456789abcdef" * 2 + "-2"),
    ("secrets_vendor_token", "dckr_pat_" + BODY20 + "Op7Qr8_"),
    ("secrets_vendor_token", "shpat_" + "0123456789abcdef" * 2),
    ("secrets_vendor_token", "lin_api_" + BODY20 * 2),
    ("secrets_vendor_token", "ntn_" + "12345678901" + ALNUM36[:35]),
    ("secrets_vendor_token", "sbp_" + "0123456789abcdef0123" * 2),
    ("secrets_vendor_token", "sb_secret_" + BODY20 + "Op_1a2b3c4d"),
    ("secrets_vendor_token", "tskey-auth-" + "kAb1Cd2CNTRL-" + BODY20),
    ("secrets_vendor_token", "AGE-SECRET-KEY-1" + "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L" * 2),
    ("secrets_vendor_token", "123456789:" + "AA" + BODY20 + "Op7Qr8St9Uv0-"),
    ("secrets_vendor_token", "GOCSPX-" + BODY20 + "Op7Qr8-_"),
    ("secrets_vendor_token", "ya29." + "a0Ab1_" + BODY20 * 3),
    ("secrets_vendor_token", "1//0" + "eAb1_" + BODY20 * 2),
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
    ("secrets_github_token", "ghs_" + "1234567_" + "not_a_jwt"),
    ("secrets_gitlab_token", "glimt-" + "fra-hverdagen-i-danmark"),
    ("secrets_slack_token", "xapp-" + "1-short"),
    ("secrets_stripe_key", "whsec_" + "test_secret"),
    ("secrets_vendor_token", "npm_" + "config_registry_and_more_words_after"),
    ("secrets_vendor_token", "npm_lifecycle_event"),
    ("secrets_vendor_token", "hf_" + "hub_download_with_a_long_suffix_here"),
    ("secrets_vendor_token", "hf_" + "x" * 34),  # placeholder
    ("secrets_vendor_token", "pypi-publish"),
    ("secrets_vendor_token", "r8_" + "optimization_rules_for_android_builds"),
    ("secrets_vendor_token", "sb_secret_" + "key_for_the_production_project"),
    ("secrets_vendor_token", "dapi" + "0123456789abcdef"),
    ("secrets_vendor_token", "12:30:45 AAAA"),
    ("secrets_vendor_token", "ya29." + "short"),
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
    "-----BEGIN RSA PRIVATE KEY-----" + "\nAAAA" * 10000,
    "-----BEGIN RSA PRIVATE KEY-----\\n" * 1600,
    "-----BEGIN PGP PRIVATE KEY BLOCK-----\n" + "A" * 50000,
    "a://b:" + "c@" * 25000,
    "://:" + "@" * 50000,
    "DB_PASS" + "\u200b" * 50000 + "WORD=hunter22",
    "password\u00a0=\u00a0" * 5000,
    'password=a:token=["' * 2600,
    "token: x=password: [" * 2500,
    "encryption_key=password: " * 2000,
    ':str="curl --user=\\"' * 7000,
    "-p " * 40000,
    "docker " + "-\\" * 20000 + " -p x",
    "docker" + " -a auth" * 6000 + " -p x",
    "curl " + "token=a;b " * 6000,
    "curl " + "token=docker;-u a:b " * 3000,
    "ghs_1_eyJ" + "a" * 50000,
    "ghs_1_eyJaaaaa." * 3300,
    "glpat-" + "a.a" * 16000,
    "xoxd-" + "%2B" * 16000,
    "hvs." * 12000,
    "1234567:" * 6000,
    "curl " * 10000,
    "curl '\"" * 7000,
    "curl" + " -u" * 16000,
    "curl" + " -u a:b" * 7000,
    "docker" + " -p a" * 10000,
    "docker login" + " -p a" * 10000,
    "--password " * 4500,
    "--password token=[ " * 2600,
    "--password token=" + "[" * 50000,
    "--password '" * 4000,
    "--password " + "a'b" * 16000,
    "--" + "a-" * 25000,
    "sshpass " * 6000,
    "https://" + "a1" * 25000,
    "grant on to " * 2000,
    "create user " * 4000,
    "create user a with" + " login" * 8000,
    "create user a identified by 'b'" + ", c identified by 'd'" * 2000,
    "set password for a = 'password=\"a " * 1500,
    "ConvertTo-SecureString 'a " * 2000,
    "twine upload -p a " * 2500,
]


@pytest.mark.parametrize("text", ADVERSARIAL, ids=lambda t: t[:20])
def test_secrets_redos_smoke(text: str) -> None:
    s = Scrubber(detectors=list(SECRET_DETECTORS))
    t0 = time.thread_time()
    s.clean(text)
    assert time.thread_time() - t0 < 1.0


# Linear, but slow enough to pass a fixed limit on a slow runner: these compare the cost
# of `count` units with that of `factor` times fewer. Linear time gives about `factor`,
# quadratic time up to its square. Values are read up to 4096 characters, so the cost of
# the first five grows faster until the text is a few times that long.
GROWTH = [
    ("", "pass_pass_pass=", 6800, 4),
    ("", "password\u200b=", 10000, 4),
    ("", "password\uff1d", 11000, 4),
    ("", "token=[password=", 6000, 4),
    ("", "token=f(password=", 6000, 4),
    ("docker ", "sshpass -p password=a ", 12000, 8),
    ("redis-cli --token=a;", "sshpass -p password=a;mysql ", 12000, 8),
    ("docker login ", "sshpass -p password=a|b ", 12000, 8),
    ("curl ", "sshpass -p encryption_key=a ", 12000, 8),
    ("mysql ", "sshpass -p encryption_key=a;b ", 12000, 8),
]


@pytest.mark.parametrize("head,unit,count,factor", GROWTH, ids=lambda t: str(t)[:20])
def test_secrets_cost_is_linear(head: str, unit: str, count: int, factor: int) -> None:
    from _timing import cpu_per_call

    s = Scrubber(detectors=list(SECRET_DETECTORS))
    small = large = float("inf")
    for _ in range(3):
        small = min(small, cpu_per_call(s.clean, head + unit * (count // factor)))
        large = min(large, cpu_per_call(s.clean, head + unit * count))
    assert large < 2 * factor * small, f"{large:.3f}s against {small:.3f}s"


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
# Secrets in typed code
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


# ---------------------------------------------------------------------------
# Tokens pasted bare, command-line passwords
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "token,label",
    [
        ("ghs_" + "1234567_" + JWT, "SECRETS_GITHUB_TOKEN"),
        ("glpat-" + BODY20 + "Op7Qr8_.01.0a1b2c3d4", "SECRETS_GITLAB_TOKEN"),
        ("glpat-" + BODY20, "SECRETS_GITLAB_TOKEN"),
        ("hvs." + BODY20 + "Op7Q", "SECRETS_VENDOR_TOKEN"),
        ("npm_" + ALNUM36, "SECRETS_VENDOR_TOKEN"),
    ],
)
def test_bare_token_whole_and_sentence_dot_kept(token: str, label: str) -> None:
    s = Scrubber(detectors=list(SECRET_DETECTORS))
    assert s.clean(f"I used {token}. Then it broke") == f"I used {{{{{label}}}}}. Then it broke"
    assert s.clean(f"X_TOKEN={token}") == f"X_TOKEN={{{{{label}}}}}"


def test_gitlab_custom_instance_prefix() -> None:
    s = Scrubber(detectors=["secrets_gitlab_token"])
    assert s.clean("acme-glpat-" + BODY20) == "acme-{{SECRETS_GITLAB_TOKEN}}"


def test_telegram_token_in_api_url() -> None:
    s = Scrubber(detectors=["secrets_vendor_token"])
    url = "https://api.telegram.org/bot" + "123456789:" + "AA" + BODY20 + "Op7Qr8St9Uv0-" + "/getMe"
    assert s.clean(url) == "https://api.telegram.org/{{SECRETS_VENDOR_TOKEN}}/getMe"


def test_url_bare_token_user() -> None:
    s = Scrubber(detectors=["secrets_url_credentials"])
    token = "0123456789abcdef" * 2 + "01234567"
    out = "git clone https://{{SECRETS_URL_CREDENTIALS}}@github.com/a/b"
    assert s.clean(f"git clone https://{token}@github.com/a/b") == out
    for user in ("git", "a-long-service-account-name-without-digits", "x" * 40, token[:32]):
        text = f"https://{user}@example.com/x"
        assert s.clean(text) == text


CLI = "{{SECRETS_CLI_PASSWORD}}"


@pytest.mark.parametrize(
    "text",
    [
        "curl -u bob:[hunter22] https://x",
        "curl -sSu bob:[hunter22] https://x",
        "curl -ubob:[hunter22] https://x",
        "curl -H 'Accept: a; q=1' 'https://x?a=1&b=2' --user \"bob:[hunter 22]\"",
        "curl -u bob:'[hunter 22]' x",
        "curl -s x \\\n  -u bob:[hunter22]",
        "curl -u [Ab1Cd2Ef3Gh4Ij5Kl6]: https://api.example.com",
        '{"command": "curl -H \\"a; b\\" -u \\"bob:[hunter22]\\" https://x", "n": 1}',
        "tool --password [hunter22] --verbose",
        "tool --password '[hunter 22]' --token \"[ab cd]\"",
        "tool --password ['it'\\''s me'] x",
        'tool --password ["a b"c] x',
        "tool --api-key [abc123] --db-password [hunter] --client-secret [zzz9]",
        "Use `--token [abc12345]` here",
        "cast send --private-key [0x" + "0123456789abcdef" * 4 + "]",
        "mysql -u root -p[hunter22] db",
        "mysqldump -uroot -p'[hunter 22]' db > x",
        "docker exec db mariadb-dump -p[hunter22] db",
        "sshpass -p [hunter22] ssh -p 22 bob@h",
        "sshpass -p '[hunter 22]' ssh h",
        "docker login -u bob -p [hunter22] ghcr.io",
        "docker login -u bob -p [hunter22]; mkdir -p out",
        "docker login -u bob -p [hunter22];[mkdir] -p out",
        "docker --config x login \\\n  -p [hunter22]",
        "az acr login -u bob -p [hunter22]",
        "crane auth login r -p [hunter22]",
        "tool --password [hunter22!] x",
        "tool --password [hunter22]|[tee] log",
        "az storage blob list --account-key [Zm9vYmFyMTIz==] --account-name x",
        "az storage blob list --storage-account-key '[Zm9vYmFyMTIz==]'",
        "twine upload -u u -p [hunter22] dist/*",
        "twine upload -p [hunter22];docker login -p [zebra99]",
        "redis-cli -a [hunter22]&&mysql -p[zebra99]|sshpass -p [zebra98] ssh h",
        "python -m twine upload dist/* -p '[hunter 22]'",
        "ALTER USER bob WITH PASSWORD '[hunter22]';",
        "alter user bob password '[hunter 22]'",
        "ALTER ROLE \"bob\" WITH LOGIN ENCRYPTED PASSWORD '[hunter22]' VALID UNTIL 'infinity'",
        "CREATE USER bob\n  WITH LOGIN\n  PASSWORD '[hun''ter22]';",
        "CREATE LOGIN sa WITH PASSWORD = N'[hunter22]', CHECK_POLICY = OFF",
        "CREATE USER IF NOT EXISTS 'a'@'%' IDENTIFIED BY '[hunter22]';",
        "CREATE USER a IDENTIFIED WITH caching_sha2_password BY '[hunter22]'",
        "CREATE USER a IDENTIFIED BY '[hunter22]', b@h IDENTIFIED BY '[zebra99]'",
        "ALTER USER a IDENTIFIED BY '[hunter22]' REPLACE '[zebra99]'",
        "GRANT ALL ON *.* TO 'a'@'%' IDENTIFIED BY \"[hunter22]\" WITH GRANT OPTION",
        "SET PASSWORD FOR 'a'@'%' = '[hunter22]';",
        "SET PASSWORD FOR a = PASSWORD('[hunter22]')",
        'psql -c "ALTER USER \\"bob\\" PASSWORD \'[hunter22]\'"',
        "psql -c 'ALTER USER bob PASSWORD '\\''[hunter22]'\\'';'",
        '$p = ConvertTo-SecureString "[hunter22]" -AsPlainText -Force',
        "(ConvertTo-SecureString -AsPlainText -Force -String '[P@ss w0rd]')",
        "helm registry login r -u bob -p [hunter22]",
        "redis-cli -h h -a [hunter22] ping",
        "mongosh -u a -p [hunter22] --authenticationDatabase admin",
    ],
)
def test_cli_password_redacts_only_the_secret(text: str) -> None:
    # The secret is marked with [ ] in each case.
    plain = re.sub(r"\[([^\]]+)\]", r"\1", text)
    expected = re.sub(r"\[([^\]]+)\]", CLI, text)
    s = Scrubber(detectors=["secrets_cli_password"])
    assert s.clean(plain) == expected
    assert Scrubber(detectors=list(SECRET_DETECTORS)).clean(plain) == expected
    assert s.clean(expected) == expected


@pytest.mark.parametrize(
    "text",
    [
        'tool --password $PASS --token "${X}" --api-key <key> --token <your key>',
        'tool --password "$(cat x)" --password {password}',
        "tool --password --verbose --password-stdin --password-file /run/x",
        "tool --max-tokens 1000 --token-ttl 1000 --secret-id my-secret --no-password dbname",
        "docker build --secret id=npm,src=.npmrc .",
        "gh auth login --with-token < token.txt",
        "--token is required. --password PASSWORD, [--token TOKEN] --token YOUR_TOKEN",
        "  -p, --password string   Password for the registry",
        "  --token       Authentication token",
        'curl -u "$USER:$PASS" x',
        "curl -u user:password x",
        "curl -u bob x",
        "curl x | docker run -u 1000:1000 img",
        "curl x; docker run --user 1000:1000 img",
        "docker run --user 1000:1000 -p 80:80 img",
        "docker run --name mysql -p3306:3306 mysql:8",
        "docker login -u bob --password-stdin",
        "mysql -u root -p db",
        "mysql -u root -p$PASS db",
        "sshpass -e ssh -p 2222 host",
        "mkdir -p some/dir",
        "ssh -p 2222 host",
        "Is --token required? Yes",
        "--password needed! See --token (required).",
        "Set --password before, --token after, --secret only, --pass also",
        "Pass --token here, --password together, --pass each time, --secret prompt",
        "--token doesn't work and --password didn't either",
        "ffmpeg --two-pass fast --max-pass 1000 --render-pass beauty",
        "aws s3 --next-token abcd1234 --page-token abcd1234 --max-tokens 4096",
        "train --pad-token hello --eos-token world --bos-token hello",
        "cosign --signing-key ./cosign.key --encryption-key keys/a.pem",
        'docker exec -it login sh -c "mkdir -p foo"',
        "oc process -f login.yaml -p NAME=foo",
        "curl -Tupload:file https://x",
        "certbot --account-key ./k.json --account-key acct.key",
        "twine upload dist/* && mkdir -p out",
        "twine check -p strict && twine upload -p $TWINE",
        "the password 'field' is required, Enter PASSWORD 'value'",
        "Create user and set the password 'field' first",
        "Create a user, then set password for the 'admin' role",
        "rows identified by 'name'; grant access to rows identified by 'id'",
        "CREATE TABLE user (password varchar(20) COMMENT 'hello')",
        "CREATE USER bob PASSWORD NULL; COMMENT ON ROLE bob IS 'hello'",
        "CREATE USER bob PASSWORD '$PASS'; CREATE USER bob PASSWORD '${PASS}'",
        "CREATE USER bob PASSWORD '<password>'; CREATE USER bob PASSWORD ':pw'",
        'db.run("ALTER USER bob PASSWORD \'" + pw + "\'")',
        "f\"ALTER USER bob PASSWORD '{pw}'\"; \"ALTER USER bob PASSWORD '%s'\"",
        "\"ALTER USER b IDENTIFIED BY '#{pw}'\"; \"ALTER USER b IDENTIFIED BY '%(pw)s'\"",
        'ConvertTo-SecureString $p -AsPlainText; ConvertTo-SecureString "$env:PW" -Force',
    ],
)
def test_cli_password_left_alone(text: str) -> None:
    assert Scrubber(detectors=["secrets_cli_password"]).clean(text) == text


@pytest.mark.parametrize(
    "text,expected",
    [
        ("x --password token=ab`cd --y", f"x --password {CLI} --y"),
        ('x --password token=["a, b" c', f"x --password {CLI}"),
        ("x --password Tr0ub-pass:hunter22", f"x --password {CLI}"),
        ("mysql -ptoken=hunter22", f"mysql -p{CLI}"),
    ],
)
def test_cli_password_overlapping_assignment_leaves_nothing(text: str, expected: str) -> None:
    assert Scrubber(detectors=list(SECRET_DETECTORS)).clean(text) == expected


CHAIN_FIRST = [
    "docker login -u u -p {}",
    "redis-cli -a {}",
    "redis-cli --token={}",
    "mongosh -p {}",
    "mongodump --password {}",
    "curl -u bob:{}",
    "curl https://x?token={}",
    "mysql -u root -p{}",
    "docker login -p token={}",
    "PASSWORD={}",
    "twine upload -p {}",
    "az storage blob list --account-key {}",
    "psql -c \"ALTER USER bob PASSWORD 'zebra99'\" --token {}",
]
CHAIN_NEXT = [
    "mkdir -p out",
    "ls -a foo",
    "docker run -u 1000:1000 -p 8080 img",
    "docker login -p zebra99",
    "sshpass -p zebra99 ssh h",
    "ALTER USER bob PASSWORD 'zebra99'",
    "CREATE USER a@h IDENTIFIED BY 'zebra99' -p out",
    '$password = ConvertTo-SecureString "zebra99" -AsPlainText',
]
CHAIN_SEPARATORS = ["; ", ";", " ; ", " | ", "|", "| ", " & ", "& ", "&", " && ", "&&"]
CHAIN_SEPARATORS += [" || ", "||", "\n", ";\n", "; \\\n ", " && \\\n "]


@pytest.mark.parametrize("sep", CHAIN_SEPARATORS)
def test_command_chain_has_no_new_match_after_redaction(sep: str) -> None:
    s = Scrubber(detectors=list(SECRET_DETECTORS))
    tr = TranscriptRedactor()
    for first in CHAIN_FIRST:
        for value in ("hunter22", '"hunter 22"', "p@ss", "a;b"):
            for after in CHAIN_NEXT:
                text = first.replace("{}", value) + sep + after
                out = s.clean(text)
                assert [m for m in s.scan(out) if m.valid] == [], (text, out)
                block = f"**User:** run\n\n```sh\n{text}\n```\n"
                line = {"type": "user", "message": {"role": "user", "content": text}}
                for transcript in (block, json.dumps(line) + "\n"):
                    audit = tr.redact_text(transcript).report["audit"]
                    assert audit["failures"] == 0, (text, audit)


@pytest.mark.parametrize(
    "text",
    [
        'passphrase=hunter22; && "/opt/my app/run"',
        'PASSWORD=hunter22; & "C:\\my app\\x.exe"',
        "Server=h;AccountKey=hunter22;X=y | 'my tool'",
    ],
)
def test_string_after_a_redacted_value_is_a_command(text: str) -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    out = s.clean(text)
    assert "hunter22" not in out
    assert s.clean(out) == out


@pytest.mark.parametrize(
    "text,secret",
    [
        ('AccountKey=`_GON;X=y && token = os.getenv("host", "YkV D4BTBf")', "YkV D4BTBf"),
        ('passphrase=[abcd && token = os.getenv("host", "YkV D4BTBf")', "YkV D4BTBf"),
        ('signing_key: "97);, secret = os.getenv("api_key", "N=X:;kI&9Rg3v")', "kI&9Rg3v"),
        ("encryption_key='abcd' && `wget --password=\"HwcPmTH`2?6Y-pLZ\" x`", "2?6Y-pLZ"),
    ],
)
def test_added_key_with_open_quote_hides_no_later_key(text: str, secret: str) -> None:
    out = Scrubber(detectors=["secrets_assignment"]).clean(text)
    assert secret not in out


@pytest.mark.parametrize(
    "text",
    [
        "SG." + "alpha_beta_gammadelta" + "." + "some_long_module_path_without_digits_in_it_x",
        "hf_" + "abcdefghijklmnopqrstuvwxyzabcdef",
    ],
)
def test_vendor_prefix_on_a_plain_identifier(text: str) -> None:
    assert Scrubber(detectors=["secrets_vendor_token"]).clean(text) == text


@pytest.mark.parametrize(
    "key,expected",
    [
        ("passphrase", True),
        ("SSH_PASSPHRASE", True),
        ("ENCRYPTION_KEY", True),
        ("encryptionKey", True),
        ("signing_key", True),
        ("AccountKey", True),
        ("contrase\u00f1a", True),
        ("CONTRASE\u00d1A", True),
        ("contrasen\u0303a", True),
        ("encryption_key_id", False),
        ("signingKeyId", False),
        ("encryption_key_type", False),
        ("assigning_key", False),
        ("public_key", False),
        ("primary_key", False),
        ("foreign_key", False),
        ("sort_key", False),
    ],
)
def test_more_secret_key_names(key: str, expected: bool) -> None:
    assert is_secret_key(key) is expected
    text = f"{key}=hunter22"
    out = f"{key}={{{{SECRETS_ASSIGNMENT}}}}" if expected else text
    assert Scrubber(detectors=["secrets_assignment"]).clean(text) == out


@pytest.mark.parametrize("sep", ["=", ": ", " = ", ":"])
@pytest.mark.parametrize(
    "key",
    ["encryption_key", "signingKey", "AccountKey", "passphrase", "contrase\u00f1a", "token"],
)
@pytest.mark.parametrize(
    "inner",
    [
        "password: hunter22",
        "password = hunter22",
        "password='hunter22'",
        "password=Bearer hunter22",
        "secret: str = hunter22",
        "api_key: password: hunter22",
    ],
)
def test_key_before_a_key_does_not_hide_its_value(key: str, sep: str, inner: str) -> None:
    out = Scrubber(detectors=["secrets_assignment"]).clean(f"{key}{sep}{inner} end")
    assert "hunter22" not in out
    assert out.startswith(key) and out.endswith(" end")


def test_azure_connection_string() -> None:
    out = Scrubber(detectors=["secrets_assignment"]).clean(
        "DefaultEndpointsProtocol=https;AccountName=acme;AccountKey=QUJD/+x1==;EndpointSuffix=x.net"
    )
    assert out.startswith("DefaultEndpointsProtocol=https;AccountName=acme;AccountKey={{")
    assert "QUJD" not in out


def test_transcript_mode_uses_the_new_detectors() -> None:
    text = "**User:** ran `sshpass -p hunter22 ssh h` with " + "npm_" + ALNUM36 + "\n"
    out = TranscriptRedactor().redact_text(text).text
    assert "{{SECRETS_CLI_PASSWORD_1}}" in out and "{{SECRETS_VENDOR_TOKEN_1}}" in out
    assert "hunter22" not in out and ALNUM36 not in out
