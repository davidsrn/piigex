"""Tests for international (intl) detectors."""

from __future__ import annotations

import pytest

from piigex import Scrubber

# ---------------------------------------------------------------------------
# INTL_BIC: Bank Identifier Code (ISO 9362)
# ---------------------------------------------------------------------------


@pytest.fixture()
def bic_scrubber() -> Scrubber:
    return Scrubber(detectors=["intl_bic"])


def _valid_bics() -> list[str]:
    from stdnum import bic

    candidates = ["DEUTDEDB", "BNPAFRPP", "CITIUS33", "DEUTDEDDXXX", "INGBNL2A"]
    return [c for c in candidates if bic.is_valid(c)]


VALID_BICS = _valid_bics()


@pytest.mark.parametrize("v", VALID_BICS)
def test_bic_valid(bic_scrubber: Scrubber, v: str) -> None:
    matches = bic_scrubber.scan(f"BIC {v}")
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("v", VALID_BICS)
def test_bic_all_letters_needs_keyword(bic_scrubber: Scrubber, v: str) -> None:
    # A BIC made only of letters reads like a code word (DATABASE), so bare it
    # is not a candidate; one with a digit (CITIUS33) still matches bare.
    matches = bic_scrubber.scan(v)
    if v.isalpha():
        assert matches == []
    else:
        assert len(matches) == 1 and matches[0].valid


def test_bic_invalid(bic_scrubber: Scrubber) -> None:
    bad = "XXXXXYYY"  # invalid country code
    from stdnum import bic

    if not bic.is_valid(bad):
        matches = bic_scrubber.scan(bad)
        if matches:
            assert not matches[0].valid


def test_bic_embedded(bic_scrubber: Scrubber) -> None:
    if not VALID_BICS:
        pytest.skip("no valid BICs available")
    v = VALID_BICS[0]
    text = f"BIC: {v} (bank)."
    m = bic_scrubber.scan(text)[0]
    assert text[m.start : m.end] == v


def test_bic_8char_and_11char(bic_scrubber: Scrubber) -> None:
    bic8 = next((b for b in VALID_BICS if len(b) == 8), None)
    bic11 = next((b for b in VALID_BICS if len(b) == 11), None)
    if bic8:
        assert bic_scrubber.scan(f"SWIFT: {bic8}")[0].valid
    if bic11:
        assert bic_scrubber.scan(f"SWIFT: {bic11}")[0].valid


# ---------------------------------------------------------------------------
# INTL_CREDIT_CARD: Payment card numbers (Luhn)
# ---------------------------------------------------------------------------


@pytest.fixture()
def cc_scrubber() -> Scrubber:
    return Scrubber(detectors=["intl_credit_card"])


# Standard test card numbers (Luhn valid, not real)
VALID_CARDS = [
    "4111111111111111",  # Visa 16-digit
    "5500005555555559",  # Mastercard
    "371449635398431",  # Amex 15-digit
    "6011111111111117",  # Discover
    "3530111333300000",  # JCB
    "30569309025904",  # Diners Club 14-digit
    "38520000023237",  # Diners Club
    "36227206271667",  # Diners Club
    "36227200700018",  # Diners Club, and a valid SIRET
    "6200000000000005",  # UnionPay
    "62000000000000000",  # UnionPay 17-digit
    "620000000000000005",  # UnionPay 18-digit
    "6205500000000000004",  # UnionPay 19-digit
    "4000000000000000006",  # Visa 19-digit
    "6759649826438453",  # Maestro
    "5018000000000000007",  # Maestro 19-digit
    "5085000000000007",  # RuPay
    "6362970000457013",  # Elo
    "9792030000000000",  # Troy
]

VALID_CARDS_SPACED = [
    "4111 1111 1111 1111",
    "5500 0055 5555 5559",
    "3714 496353 98431",  # Amex 4-6-5 grouping
    "3530 1113 3330 0000",
    "3530-1113-3330-0000",
    "3530.1113.3330.0000",
    "3530 1113\n3330 0000",
    "3056 930902 5904",  # Diners 4-6-4 grouping
    "3056-930902-5904",
    "3056.930902.5904",
    "3056 930902\n5904",
    "6205 5000 0000 0000 004",
    "4000 0000 0000 0000 006",
    "4000-0000-0000-0000-006",
]


@pytest.mark.parametrize("v", VALID_CARDS)
def test_cc_valid(cc_scrubber: Scrubber, v: str) -> None:
    matches = cc_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("v", VALID_CARDS_SPACED)
def test_cc_valid_spaced(cc_scrubber: Scrubber, v: str) -> None:
    matches = cc_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


def test_cc_invalid_luhn(cc_scrubber: Scrubber) -> None:
    bad = "4111111111111110"  # wrong Luhn check digit
    matches = cc_scrubber.scan(bad)
    assert len(matches) == 1 and not matches[0].valid


def test_cc_embedded(cc_scrubber: Scrubber) -> None:
    v = VALID_CARDS[0]
    text = f"Card: {v} (expires 12/26)."
    m = cc_scrubber.scan(text)[0]
    assert text[m.start : m.end] == v


def test_cc_not_redacted_when_invalid(cc_scrubber: Scrubber) -> None:
    bad = "4111111111111110"
    result = cc_scrubber.clean(f"Card: {bad}")
    assert bad in result


@pytest.mark.parametrize(
    "number",
    [
        "4111111111111111123",  # the 19-digit form fails Luhn, and compact digits are one number
        "3065930902590",  # 13 digits
        "30600000000005",  # 306 is no Diners Club range
        "3527000000000001",  # below the JCB range
        "3590000000000001",  # above it
        "5600000000000003",  # 56-58 and most of 50 and 6 are not in the Maestro subset
        "501800000005",  # Maestro of 12 digits
        "400000000000000006",  # Visa has no 18-digit form
    ],
)
def test_cc_outside_the_ranges(cc_scrubber: Scrubber, number: str) -> None:
    assert cc_scrubber.clean(number) == number


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("4111 1111 1111 1111 123", "{{CREDIT_CARD}} 123"),
        ("4111-1111-1111-1111-123", "{{CREDIT_CARD}}-123"),
        ("4111 1111 1111 1111 100 EUR", "{{CREDIT_CARD}} 100 EUR"),
    ],
)
def test_cc_keeps_the_card_before_a_code(cc_scrubber: Scrubber, text: str, expected: str) -> None:
    # Read as 19 digits these fail Luhn; the 16-digit card must not be lost with them.
    assert cc_scrubber.clean(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # The first 16 digits pass Luhn in a new range and would hide the end of the card.
        ("order 3539 4111 1111 1111 1111", "order {{CREDIT_CARD}}"),
        ("order 3539\n4111 1111 1111 1111", "order {{CREDIT_CARD}}"),
        ("order 3539 1004 4111 1111 1111 1111", "order {{CREDIT_CARD}}"),
        ("order 3530 1111 1006 3714 496353 98431", "order {{CREDIT_CARD}}"),
        ("order 3530 4111 1111 1111 1111", "order 3530 {{CREDIT_CARD}}"),
        ("client 3000000005 3714 496353 98431", "client 3000000005 {{CREDIT_CARD}}"),
        ("4111 1111 1111 1111 102-45-6789", "{{CREDIT_CARD}} 102-45-6789"),
        ("3530 1113 3330 0000 4111 1111 1111 1111", "{{CREDIT_CARD}} {{CREDIT_CARD}}"),
    ],
)
def test_cc_never_hides_part_of_the_next_card(
    cc_scrubber: Scrubber, text: str, expected: str
) -> None:
    assert cc_scrubber.clean(text) == expected


def test_cc_label_against_siret() -> None:
    # 14 digits that are a Diners Club number and a SIRET at once.
    both = "36227200700018"
    s = Scrubber()
    assert s.clean(both) == "{{FR_SIRET}}"
    assert s.clean(f"Diners {both}") == "Diners {{CREDIT_CARD}}"
    assert s.clean(f"Diners, SIRET {both}") == "Diners, SIRET {{FR_SIRET}}"


# ---------------------------------------------------------------------------
# INTL_EMAIL: Email addresses (RFC 5321)
# ---------------------------------------------------------------------------


@pytest.fixture()
def email_scrubber() -> Scrubber:
    return Scrubber(detectors=["intl_email"])


VALID_EMAILS = [
    "user@example.com",
    "test.email+filter@domain.co.uk",
    "john.doe@sub.company.org",
    "admin@localhost.io",
]


@pytest.mark.parametrize("v", VALID_EMAILS)
def test_email_valid(email_scrubber: Scrubber, v: str) -> None:
    matches = email_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


def test_email_embedded(email_scrubber: Scrubber) -> None:
    v = VALID_EMAILS[0]
    text = f"Contact us at {v} for details."
    m = email_scrubber.scan(text)[0]
    assert text[m.start : m.end] == v


def test_email_normalize_lowercases(email_scrubber: Scrubber) -> None:
    from piigex.detectors import get_registry

    det = get_registry()["intl_email"]
    assert det.normalize("User@EXAMPLE.COM") == "user@example.com"


def test_email_no_fire_on_no_at(email_scrubber: Scrubber) -> None:
    assert email_scrubber.scan("notanemail") == []


def test_email_no_fire_on_no_domain(email_scrubber: Scrubber) -> None:
    assert email_scrubber.scan("user@") == []


@pytest.mark.parametrize(
    "v",
    [
        "sean.o'brien@example.com",
        "sean.o\u2019brien@example.com",
        "rock'n'roll@example.com",
        "r&d@example.com",
        "ana@пример.рф",
        "иван@пример.рф",
        "иван@example.com",
        "ana@mail.пример.рф",
        "ana@пример.xn--p1ai",
        "ana%40пример.рф",
        "user@例え.jp",
        "user@例え.テスト",
        "ana@example.中国",
        "田中.太郎@例え.jp",
        "δοκιμή@παράδειγμα.δοκιμή",
        "test@उदाहरण.भारत",
        "admin@موقع.مصر",
    ],
)
def test_email_wider_forms(email_scrubber: Scrubber, v: str) -> None:
    assert email_scrubber.clean(f"Mail {v}, please.") == "Mail {{EMAIL}}, please."
    assert email_scrubber.clean(f"'{v}'") == "'{{EMAIL}}'"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("'ana@example.com'", "'{{EMAIL}}'"),
        ("user='ana@example.com'", "user='{{EMAIL}}'"),
        ("{'a':'ana@example.com'}", "{'a':'{{EMAIL}}'}"),
        ("b'ana@example.com'", "b'{{EMAIL}}'"),
        ("rb'ana@example.com'", "rb'{{EMAIL}}'"),
        ("N'ana@example.com'", "N'{{EMAIL}}'"),
        ("mail N'Diaye@example.com", "mail {{EMAIL}}"),
        ("email=ana@example.com", "email={{EMAIL}}"),
        ("?email=ana@example.com&x=1", "?email={{EMAIL}}&x=1"),
        ("?email=ana%40example.com&x=1", "?email={{EMAIL}}&x=1"),
        ("?a=ana%40example.com&bob@example.com", "?a={{EMAIL}}&{{EMAIL}}"),
        ("a=1&ana@example.com", "a=1&{{EMAIL}}"),
        ("?flag&ana@example.com", "?flag&{{EMAIL}}"),
        ("?a&b&ana@example.com", "?a&b&{{EMAIL}}"),
        ("&lt;ana@example.com&gt;", "&lt;{{EMAIL}}&gt;"),
        ("path/ana@example.com", "path/{{EMAIL}}"),
        ("mailto:ana@example.com", "mailto:{{EMAIL}}"),
        ("{{TOKEN}}ana@example.com", "{{TOKEN}}{{EMAIL}}"),
        ("**ana@example.com**", "**{{EMAIL}}**"),
        ("`ana@example.com`|ana@example.com", "`{{EMAIL}}`|{{EMAIL}}"),
        ("https://ana:x@example.com/a@b", "https://ana:{{EMAIL}}/a@b"),
        # Prose in a script with no spaces keeps out of an address in Latin letters.
        ("邮箱123456789@qq.com", "邮箱{{EMAIL}}"),
        ("主机root@db.example.com执行script.sh", "主机{{EMAIL}}执行script.sh"),
        ("info@example.com.これは", "{{EMAIL}}.これは"),
        ("メールはinfo@例え.jpまで", "メールは{{EMAIL}}まで"),
        ("連絡先は田中@例え.jpまで", "{{EMAIL}}まで"),
        ("使用@app.route装饰器", "使用@app.route装饰器"),
        ("张@李四.ana@example.com", "张@李四{{EMAIL}}"),
    ],
)
def test_email_keeps_out_of_what_surrounds_it(
    email_scrubber: Scrubber, text: str, expected: str
) -> None:
    assert email_scrubber.clean(text) == expected


# ---------------------------------------------------------------------------
# INTL_IPV4: IPv4 addresses
# ---------------------------------------------------------------------------


@pytest.fixture()
def ipv4_scrubber() -> Scrubber:
    return Scrubber(detectors=["intl_ipv4"])


VALID_IPV4S = [
    "192.168.1.1",
    "10.0.0.1",
    "172.16.254.1",
]

# Addresses that never name a host: matched, but not redacted.
SKIPPED_IPV4S = ["255.255.255.255", "0.0.0.0", "127.0.0.1", "255.255.255.0", "224.0.0.251"]


@pytest.mark.parametrize("v", VALID_IPV4S)
def test_ipv4_valid(ipv4_scrubber: Scrubber, v: str) -> None:
    matches = ipv4_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize("v", SKIPPED_IPV4S)
def test_ipv4_skipped(ipv4_scrubber: Scrubber, v: str) -> None:
    matches = ipv4_scrubber.scan(v)
    assert len(matches) == 1 and not matches[0].valid


def test_ipv4_embedded(ipv4_scrubber: Scrubber) -> None:
    v = "192.168.1.1"
    text = f"Server at {v} is unreachable."
    m = ipv4_scrubber.scan(text)[0]
    assert text[m.start : m.end] == v


def test_ipv4_invalid_octet(ipv4_scrubber: Scrubber) -> None:
    assert ipv4_scrubber.scan("256.1.1.1") == []
    assert ipv4_scrubber.scan("192.168.1.999") == []


def test_ipv4_no_fire_on_too_few_octets(ipv4_scrubber: Scrubber) -> None:
    assert ipv4_scrubber.scan("192.168.1") == []


def test_ipv4_no_fire_on_too_many_octets(ipv4_scrubber: Scrubber) -> None:
    assert ipv4_scrubber.scan("192.168.1.1.1") == []
    assert ipv4_scrubber.scan("version 1.2.3.4.5") == []
    assert ipv4_scrubber.scan("1.2.3.45.6") == []


@pytest.mark.parametrize(
    "text,expected",
    [
        ("ip 10.0.0.5.", "ip {{IPV4}}."),
        ("10.0.0.5.\n", "{{IPV4}}.\n"),
        ("(10.0.0.5).", "({{IPV4}})."),
        ("Server at 192.168.1.20. Then", "Server at {{IPV4}}. Then"),
        ("at 10.0.0.5.\n", "at {{IPV4}}.\n"),
        ("ip=10.0.0.5.;", "ip={{IPV4}}.;"),
    ],
)
def test_ipv4_before_a_full_stop(ipv4_scrubber: Scrubber, text: str, expected: str) -> None:
    assert ipv4_scrubber.clean(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "python-3.10.0.1.tar.gz",
        "pkg-1.2.3.4.whl",
        "jdk-11.0.2.1.zip",
        "app 4.8.0.1.dev0",
        "lib 2.4.1.0.post1",
        "ver 6.1.0.12.el8",
        "fw 1.0.0.1.bin",
        "1.2.3.4.a",
        "00:11:22:33:44:55.txt",
        "1.2.3.4.5",
        "v1.2.3.4.5",
        "192.168.1.20.0",
        "mac 0011.2233.4455.6677",
        "10.0.0.5.example.com",
        "file 10.0.0.5.log",
    ],
)
def test_ip_and_mac_not_before_a_word(text: str) -> None:
    assert Scrubber(detectors=["intl_ipv4", "intl_mac"]).clean(text) == text


def test_ipv4_no_fire_on_leading_zeros(ipv4_scrubber: Scrubber) -> None:
    assert ipv4_scrubber.scan("01.02.03.04") == []
    assert ipv4_scrubber.scan("192.168.001.001") == []


# ---------------------------------------------------------------------------
# INTL_IPV6: IPv6 addresses
# ---------------------------------------------------------------------------


@pytest.fixture()
def ipv6_scrubber() -> Scrubber:
    return Scrubber(detectors=["intl_ipv6"])


VALID_IPV6S = [
    "::1",
    "2001:db8::1",
    "fe80::1",
    "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
    "::",
]


@pytest.mark.parametrize("v", VALID_IPV6S)
def test_ipv6_valid(ipv6_scrubber: Scrubber, v: str) -> None:
    matches = ipv6_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


def test_ipv6_embedded(ipv6_scrubber: Scrubber) -> None:
    v = "::1"
    text = f"Loopback is {v}."
    m = ipv6_scrubber.scan(text)[0]
    assert text[m.start : m.end] == v


def test_ipv6_normalize(ipv6_scrubber: Scrubber) -> None:
    from piigex.detectors import get_registry

    det = get_registry()["intl_ipv6"]
    assert det.normalize("2001:0DB8:0000:0000:0000:0000:0000:0001") == "2001:db8::1"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("::ffff:203.0.113.77", "{{IPV6}}"),
        ("64:ff9b::203.0.113.77", "{{IPV6}}"),
        ("0:0:0:0:0:ffff:203.0.113.77", "{{IPV6}}"),
        ("2001:db8:1:2:3::203.0.113.77", "{{IPV6}}"),
        ("2001:db8::a:b:203.0.113.77", "{{IPV6}}"),
        ("::FFFF:203.0.113.77", "{{IPV6}}"),
        ("::1.2.3.4", "{{IPV6}}"),
        ("[::ffff:1.2.3.4]:443", "[{{IPV6}}]:443"),
        ("::ffff:1.2.3.4:443", "{{IPV6}}:443"),
        ("::ffff:0.0.0.0/96", "{{IPV6}}/96"),
        ("from ::ffff:203.0.113.77.", "from {{IPV6}}."),
        ("2001:db8::1.", "{{IPV6}}."),
        ("2001:db8::1.443 > 2001:db8::2.80", "{{IPV6}}.443 > {{IPV6}}.80"),
        ("::ffff:203.0.113.999", "{{IPV6}}"),
        ("::ffff:010.0.0.1", "{{IPV6}}"),
        ("1:2:3:4:5::6:7:203.0.113.77", "1:2:3:4:5::6:7:{{IPV4}}"),
        ("at 12:30:203.0.113.77", "at 12:30:{{IPV4}}"),
    ],
)
def test_ipv6_with_ipv4_tail(text: str, expected: str) -> None:
    assert Scrubber(detectors=["intl_ipv4", "intl_ipv6"]).clean(text) == expected


def test_ipv6_invalid(ipv6_scrubber: Scrubber) -> None:
    bad = "gggg::1"  # invalid hex chars
    matches = ipv6_scrubber.scan(bad)
    if matches:
        assert not matches[0].valid


# ---------------------------------------------------------------------------
# INTL_MAC: MAC / EUI-48 addresses
# ---------------------------------------------------------------------------


@pytest.fixture()
def mac_scrubber() -> Scrubber:
    return Scrubber(detectors=["intl_mac"])


VALID_MACS = [
    "00:11:22:33:44:55",  # colon-separated
    "00-11-22-33-44-55",  # hyphen-separated
    "0011.2233.4455",  # Cisco dot notation
    "aa:bb:cc:dd:ee:ff",  # lowercase colon
    "FF:EE:DD:CC:BB:AA",  # uppercase colon
]


@pytest.mark.parametrize("v", VALID_MACS)
def test_mac_valid(mac_scrubber: Scrubber, v: str) -> None:
    matches = mac_scrubber.scan(v)
    assert len(matches) == 1 and matches[0].valid


@pytest.mark.parametrize(
    "text,expected",
    [
        ("MAC 00:11:22:33:44:55.", "MAC {{MAC}}."),
        ("MAC 0011.2233.4455.", "MAC {{MAC}}."),
        ("mac 0011.2233.4455.", "mac {{MAC}}."),
        ("MAC 00-11-22-33-44-55.\n", "MAC {{MAC}}.\n"),
    ],
)
def test_mac_before_a_full_stop(mac_scrubber: Scrubber, text: str, expected: str) -> None:
    assert mac_scrubber.clean(text) == expected


def test_mac_no_fire_before_more_groups(mac_scrubber: Scrubber) -> None:
    assert mac_scrubber.scan("0011.2233.4455.6677") == []
    assert mac_scrubber.scan("00:11:22:33:44:55.66") == []


def test_mac_embedded(mac_scrubber: Scrubber) -> None:
    v = "00:11:22:33:44:55"
    text = f"Interface MAC: {v} (hardware)"
    m = mac_scrubber.scan(text)[0]
    assert text[m.start : m.end] == v


def test_mac_normalize(mac_scrubber: Scrubber) -> None:
    from piigex.detectors import get_registry

    det = get_registry()["intl_mac"]
    assert det.normalize("00:11:22:33:44:55") == "001122334455"


def test_mac_no_fire_on_too_few_pairs(mac_scrubber: Scrubber) -> None:
    assert mac_scrubber.scan("00:11:22:33:44") == []


def test_mac_no_fire_on_non_hex(mac_scrubber: Scrubber) -> None:
    assert mac_scrubber.scan("ZZ:11:22:33:44:55") == []


# --- git remotes (docs/specs/eval-findings.md, G) --------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "git@github.com:northwind-books/payments.git",
        "ssh://git@github.com/northwind-books/payments.git",
        "ssh://git@ssh.dev.azure.com/v3/org/repo",
        "git@gitlab.com:group/repo.git",
        "git@bitbucket.org:team/repo.git",
        "git@codeberg.org:ana/repo.git",
    ],
)
def test_email_skips_public_forge_remotes(text: str) -> None:
    assert Scrubber().clean(text) == text


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("git@git.northwind-books.com:ana/repo.git", "{{EMAIL}}:ana/repo.git"),
        ("git@gitlab.example.com:group/sub/repo.git", "{{EMAIL}}:group/sub/repo.git"),
        ("Mail git@example.com about it.", "Mail {{EMAIL}} about it."),
        ("Mail git@github.com: they reply fast.", "Mail {{EMAIL}}: they reply fast."),
        ("Mail git@github.com about it.", "Mail {{EMAIL}} about it."),
        ("deploy@build-07.example.com:/tmp/x", "{{EMAIL}}:/tmp/x"),
        ("Git@example.com:x and agit@example.com:x", "{{EMAIL}}:x and {{EMAIL}}:x"),
        ("Git@github.com:x and agit@github.com:x", "{{EMAIL}}:x and {{EMAIL}}:x"),
        ("git%40github.com:x", "{{EMAIL}}:x"),
    ],
)
def test_email_other_git_addresses_as_on_dev(text: str, expected: str) -> None:
    assert Scrubber().clean(text) == expected
