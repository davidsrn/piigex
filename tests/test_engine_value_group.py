from __future__ import annotations

import re
from collections.abc import Iterator
from typing import ClassVar

import pytest

from piigex import Scrubber
from piigex.detectors import _REGISTRY, register
from piigex.detectors.base import Detector
from piigex.presets import SECRET_DETECTORS


class _KeyValueDetector(Detector):
    name = "_test_kv"
    token = "TEST_KV"
    region = "intl"
    feasibility = "high"
    default_enabled = False
    value_group: ClassVar[str | None] = "_test_kv_value"
    pattern = re.compile(
        r"(?<![A-Za-z0-9_])SECRET=(?P<_test_kv_value>[a-z0-9]{4,32})(?=;)", re.ASCII
    )

    def validate(self, candidate: str) -> bool:
        return candidate != "skip"

    def normalize(self, candidate: str) -> str:
        return candidate


class _BadGroupDetector(Detector):
    name = "_test_bad_group"
    token = "BAD"
    region = "intl"
    feasibility = "high"
    default_enabled = False
    value_group: ClassVar[str | None] = "_test_bad_group_missing"
    pattern = re.compile(r"BAD=(?P<_test_bad_group_value>\d+)", re.ASCII)

    def validate(self, candidate: str) -> bool:
        return True


class _UnprefixedGroupDetector(Detector):
    name = "_test_unprefixed"
    token = "UNPREFIXED"
    region = "intl"
    feasibility = "high"
    default_enabled = False
    value_group: ClassVar[str | None] = "value"
    pattern = re.compile(r"UNP=(?P<value>\d+)", re.ASCII)

    def validate(self, candidate: str) -> bool:
        return True


@pytest.fixture()
def kv() -> Iterator[Scrubber]:
    register(_KeyValueDetector())
    try:
        yield Scrubber(detectors=["_test_kv", "intl_email"])
    finally:
        _REGISTRY.pop("_test_kv", None)


def test_value_group_span_is_group_span(kv: Scrubber) -> None:
    text = "cfg SECRET=abcd1234; done"
    matches = kv.scan(text)
    assert len(matches) == 1
    m = matches[0]
    assert m.name == "_test_kv"
    assert m.value == "abcd1234"
    assert (m.start, m.end) == (text.index("abcd1234"), text.index("abcd1234") + 8)
    assert text[m.start : m.end] == "abcd1234"


def test_value_group_clean_keeps_key_text(kv: Scrubber) -> None:
    assert kv.clean("SECRET=abcd1234; ok") == "SECRET={{TEST_KV}}; ok"


def test_value_group_validate_receives_group_text(kv: Scrubber) -> None:
    matches = kv.scan("SECRET=skip;")
    assert len(matches) == 1
    assert not matches[0].valid
    assert matches[0].value == "skip"
    assert kv.clean("SECRET=skip;") == "SECRET=skip;"


def test_value_group_stable_tokens() -> None:
    register(_KeyValueDetector())
    try:
        s = Scrubber(detectors=["_test_kv"], stable_tokens=True)
        out = s.clean("SECRET=aaaa1111; SECRET=bbbb2222; SECRET=aaaa1111;")
        assert out == "SECRET={{TEST_KV_1}}; SECRET={{TEST_KV_2}}; SECRET={{TEST_KV_1}};"
    finally:
        _REGISTRY.pop("_test_kv", None)


def test_value_group_followed_by_other_match(kv: Scrubber) -> None:
    text = "SECRET=abcd1234; mail alice@example.com"
    names = [m.name for m in kv.scan(text)]
    assert names == ["_test_kv", "intl_email"]
    assert kv.clean(text) == "SECRET={{TEST_KV}}; mail {{EMAIL}}"


def test_detectors_without_value_group_unchanged() -> None:
    s = Scrubber(detectors=["intl_email"])
    text = "write to alice@example.com today"
    m = s.scan(text)
    assert len(m) == 1
    assert (m[0].start, m[0].end) == (9, 26)
    assert m[0].value == "alice@example.com"
    assert Detector.value_group is None


def test_value_group_missing_from_pattern_rejected() -> None:
    register(_BadGroupDetector())
    try:
        with pytest.raises(ValueError, match="value_group"):
            Scrubber(detectors=["_test_bad_group"])
    finally:
        _REGISTRY.pop("_test_bad_group", None)


def test_value_group_name_needs_no_prefix() -> None:
    # Grouped detectors run outside the combined regex, so any group name works.
    register(_UnprefixedGroupDetector())
    try:
        s = Scrubber(detectors=["_test_unprefixed"])
        assert s.clean("UNP=1234") == "UNP={{UNPREFIXED}}"
    finally:
        _REGISTRY.pop("_test_unprefixed", None)


class _OptionalGroupDetector(Detector):
    name = "_test_optional"
    token = "OPTIONAL"
    region = "intl"
    feasibility = "high"
    default_enabled = False
    value_group: ClassVar[str | None] = "_test_optional_value"
    pattern = re.compile(r"OPT(?:=(?P<_test_optional_value>\d{4})|!)", re.ASCII)
    seen: ClassVar[list[str]] = []

    def validate(self, candidate: str) -> bool:
        self.seen.append(candidate)
        return True


def test_value_group_none_is_skipped() -> None:
    register(_OptionalGroupDetector())
    try:
        _OptionalGroupDetector.seen.clear()
        s = Scrubber(detectors=["_test_optional"])
        assert s.clean("OPT! OPT=1234") == "OPT! OPT={{OPTIONAL}}"
        assert _OptionalGroupDetector.seen == ["1234"]
    finally:
        _REGISTRY.pop("_test_optional", None)


SECRETS_AND_IBAN = [*SECRET_DETECTORS, "intl_iban"]
AWS = "AKIAIOSFODNN7EXAMPLF"
IBAN = "DE89370400440532013000"


@pytest.mark.parametrize(
    "text,expected",
    [
        (f"{AWS}_secret=hunter22", "{{SECRETS_AWS_ACCESS_KEY}}_secret={{SECRETS_ASSIGNMENT}}"),
        (f"user_{IBAN}_password=hunter22", "user_{{IBAN}}_password={{SECRETS_ASSIGNMENT}}"),
        (
            f"AWS_ACCESS_KEY_ID=${{AWS:-{AWS}}}",
            "AWS_ACCESS_KEY_ID=${AWS:-{{SECRETS_AWS_ACCESS_KEY}}}",
        ),
    ],
)
def test_pii_in_key_or_rejected_value_is_scanned(text: str, expected: str) -> None:
    assert Scrubber(detectors=SECRETS_AND_IBAN).clean(text) == expected


GHP = "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def test_main_scan_wins_overlap() -> None:
    s = Scrubber(detectors=list(SECRET_DETECTORS))
    text = f"GITHUB_TOKEN={GHP}"
    assert [m.name for m in s.scan(text)] == ["secrets_github_token"]
    assert s.clean(text) == "GITHUB_TOKEN={{SECRETS_GITHUB_TOKEN}}"


def test_prefer_breaks_identical_span_tie() -> None:
    s = Scrubber(detectors=list(SECRET_DETECTORS), prefer=["secrets_assignment"])
    assert s.clean(f"GITHUB_TOKEN={GHP}") == "GITHUB_TOKEN={{SECRETS_ASSIGNMENT}}"
    s2 = Scrubber(detectors=list(SECRET_DETECTORS), prefer=["secrets_github_token"])
    assert s2.clean(f"GITHUB_TOKEN={GHP}") == "GITHUB_TOKEN={{SECRETS_GITHUB_TOKEN}}"


def test_value_covering_main_match_wins() -> None:
    # The value runs past the token, so the assignment redacts all of it.
    s = Scrubber(detectors=list(SECRET_DETECTORS))
    assert s.clean(f"GITHUB_TOKEN={GHP}xyz!") == "GITHUB_TOKEN={{SECRETS_ASSIGNMENT}}"


class _SpanDetector(Detector):
    name = "_test_span"
    token = "SPAN"
    region = "intl"
    feasibility = "high"
    default_enabled = False
    pattern = re.compile(r"\d{4};x", re.ASCII)

    def validate(self, candidate: str) -> bool:
        return True


def test_partial_overlap_keeps_main_match_even_with_prefer() -> None:
    register(_KeyValueDetector())
    register(_SpanDetector())
    try:
        s = Scrubber(detectors=["_test_kv", "_test_span"], prefer=["_test_kv"])
        assert s.clean("SECRET=ab1234;x") == "SECRET={{TEST_KV}}{{SPAN}}"
    finally:
        _REGISTRY.pop("_test_kv", None)
        _REGISTRY.pop("_test_span", None)


def test_invalid_main_match_dropped_under_valid_value() -> None:
    s = Scrubber(detectors=["secrets_assignment", "intl_iban"])
    text = "DB_PASSWORD=DE00370400440532013000"
    assert [(m.name, m.valid) for m in s.scan(text)] == [("secrets_assignment", True)]
    assert s.clean(text) == "DB_PASSWORD={{SECRETS_ASSIGNMENT}}"


def test_invalid_value_group_match_reported_without_overlap() -> None:
    s = Scrubber(detectors=["secrets_assignment"])
    m = s.scan("PASSWORD=changeme")
    assert [(x.name, x.valid, x.value) for x in m] == [("secrets_assignment", False, "changeme")]


def test_validate_false_value_group_yields_to_any_main_match() -> None:
    s = Scrubber(detectors=["secrets_assignment", "intl_iban"], validate=False)
    text = "DB_PASSWORD=DE00370400440532013000 PASSWORD=changeme"
    assert s.clean(text) == "DB_PASSWORD={{IBAN}} PASSWORD={{SECRETS_ASSIGNMENT}}"


def test_results_sorted_by_start() -> None:
    s = Scrubber(detectors=SECRETS_AND_IBAN)
    text = f"PASSWORD=hunter22 {IBAN} TOKEN=abcd1234 {AWS}"
    starts = [m.start for m in s.scan(text)]
    assert starts == sorted(starts) and len(starts) == 4


class _KeyAwareDetector(Detector):
    name = "_test_keyed"
    token = "KEYED"
    region = "intl"
    feasibility = "high"
    default_enabled = False
    key_aware = True
    pattern = re.compile(r"(?!)")

    def validate(self, candidate: str) -> bool:
        return True

    def match_key(self, key: str) -> bool:
        return key == "magic"

    def validate_keyed(self, value: str) -> bool:
        return value != "skip"


def test_key_aware_found_by_classvar_not_name() -> None:
    assert Detector.key_aware is False
    register(_KeyAwareDetector())
    try:
        s = Scrubber(detectors=["_test_keyed"])
        out = s.clean_json({"magic": "abc", "other": "abc", "nested": {"magic": "skip"}})
        assert out == {"magic": "{{KEYED}}", "other": "abc", "nested": {"magic": "skip"}}
    finally:
        _REGISTRY.pop("_test_keyed", None)


def test_base_detector_key_hooks_default() -> None:
    register(_KeyValueDetector())
    try:
        det = Scrubber(detectors=["_test_kv"])._det_by_name["_test_kv"]
        assert det.match_key("password") is False
        assert det.validate_keyed("skip") is False
        assert det.validate_keyed("abcd") is True
    finally:
        _REGISTRY.pop("_test_kv", None)


class _EqDetector(Detector):
    name = "_test_eq"
    token = "EQ"
    region = "intl"
    feasibility = "high"
    default_enabled = False
    pattern = re.compile(r"=[a-z]{2}\d{2}", re.ASCII)

    def validate(self, candidate: str) -> bool:
        return True


def test_main_match_from_key_into_value_leaves_no_value_chars() -> None:
    register(_KeyValueDetector())
    register(_EqDetector())
    try:
        s = Scrubber(detectors=["_test_kv", "_test_eq"])
        assert s.clean("SECRET=ab1234;") == "SECRET{{EQ}}{{TEST_KV}};"
    finally:
        _REGISTRY.pop("_test_kv", None)
        _REGISTRY.pop("_test_eq", None)
