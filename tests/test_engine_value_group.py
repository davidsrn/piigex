from __future__ import annotations

import re
from collections.abc import Iterator
from typing import ClassVar

import pytest

from piigex import Scrubber
from piigex.detectors import _REGISTRY, register
from piigex.detectors.base import Detector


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


def test_value_group_must_be_prefixed_with_name() -> None:
    register(_UnprefixedGroupDetector())
    try:
        with pytest.raises(ValueError, match="value_group"):
            Scrubber(detectors=["_test_unprefixed"])
    finally:
        _REGISTRY.pop("_test_unprefixed", None)
