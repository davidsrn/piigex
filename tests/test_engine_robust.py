"""A validator or normalizer that raises must never crash scan(), clean() or the JSON paths.

A raising validator counts as valid, so the value is redacted: a crashed check
must never leave the value visible.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import ClassVar

import pytest

from piigex import Scrubber
from piigex.detectors import _REGISTRY, register
from piigex.detectors.base import Detector


class _RaisingValidate(Detector):
    name = "_test_raise_validate"
    token = "RAISEV"
    region = "intl"
    feasibility = "high"
    default_enabled = False
    pattern = re.compile(r"(?<![A-Z])RAISE\d{3}(?!\d)", re.ASCII)

    def validate(self, candidate: str) -> bool:
        raise KeyError(candidate)


class _RaisingNormalize(Detector):
    name = "_test_raise_normalize"
    token = "NORM"
    region = "intl"
    feasibility = "high"
    default_enabled = False
    pattern = re.compile(r"(?<![A-Z])NORM\d(?!\d)", re.ASCII)

    def validate(self, candidate: str) -> bool:
        return True

    def normalize(self, candidate: str) -> str:
        raise ValueError(candidate)


class _RaisingGrouped(Detector):
    name = "_test_raise_grouped"
    token = "RAISEG"
    region = "intl"
    feasibility = "high"
    default_enabled = False
    value_group: ClassVar[str | None] = "_test_raise_grouped_value"
    key_aware = True
    pattern = re.compile(r"RG=(?P<_test_raise_grouped_value>[a-z]{4})", re.ASCII)

    def validate(self, candidate: str) -> bool:
        raise IndexError(candidate)

    def match_key(self, key: str) -> bool:
        return key == "rg"


class _Interrupting(Detector):
    name = "_test_interrupt"
    token = "INTR"
    region = "intl"
    feasibility = "high"
    default_enabled = False
    pattern = re.compile(r"INTR", re.ASCII)

    def validate(self, candidate: str) -> bool:
        raise KeyboardInterrupt


@pytest.fixture(autouse=True)
def _registered() -> Iterator[None]:
    dets = [_RaisingValidate(), _RaisingNormalize(), _RaisingGrouped(), _Interrupting()]
    for d in dets:
        register(d)
    yield
    for d in dets:
        _REGISTRY.pop(d.name, None)


def test_raising_validator_counts_as_valid() -> None:
    s = Scrubber(detectors=["_test_raise_validate", "intl_email"])
    text = "id RAISE123 for ana@example.com"
    assert s.clean(text) == "id {{RAISEV}} for {{EMAIL}}"
    matches = s.scan(text)
    assert [(m.name, m.valid) for m in matches] == [
        ("_test_raise_validate", True),
        ("intl_email", True),
    ]


def test_raising_validator_redacted_without_validation() -> None:
    s = Scrubber(detectors=["_test_raise_validate"], validate=False)
    assert s.clean("id RAISE123") == "id {{RAISEV}}"


def test_raising_normalizer_falls_back_to_raw_value() -> None:
    s = Scrubber(detectors=["_test_raise_normalize"], stable_tokens=True)
    assert s.clean("NORM1 NORM1 NORM2") == "{{NORM_1}} {{NORM_1}} {{NORM_2}}"


def test_raising_value_group_validator_counts_as_valid() -> None:
    assert Scrubber(detectors=["_test_raise_grouped"]).clean("RG=abcd") == "RG={{RAISEG}}"
    s = Scrubber(detectors=["_test_raise_grouped"], validate=False)
    assert s.clean("RG=abcd") == "RG={{RAISEG}}"


def test_raising_keyed_validator_counts_as_valid() -> None:
    s = Scrubber(detectors=["_test_raise_grouped"])
    assert s.clean_json({"rg": "abcd", "other": "RG=wxyz"}) == {
        "rg": "{{RAISEG}}",
        "other": "RG={{RAISEG}}",
    }
    assert [(m.name, m.value, m.path) for m in s.scan_json({"rg": "abcd"})] == [
        ("_test_raise_grouped", "abcd", "rg")
    ]


def test_keyboard_interrupt_propagates() -> None:
    with pytest.raises(KeyboardInterrupt):
        Scrubber(detectors=["_test_interrupt"]).scan("INTR")
