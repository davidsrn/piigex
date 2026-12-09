import pytest

from piigex import Scrubber
from piigex.core import _merge_invalid
from piigex.types import Match


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("1234 5678 9012 3456 4111111111111111", "4111111111111111"),
        ("DE00 0000 0000 192.168.1.20", "192.168.1.20"),
        ("ref 0000000000 DE89370400440532013000", "DE89370400440532013000"),
    ],
)
def test_invalid_candidate_does_not_hide_valid_one(text: str, secret: str) -> None:
    out = Scrubber().clean(text)
    assert secret not in out


def test_invalid_match_still_reported_when_alone() -> None:
    matches = Scrubber(detectors=["intl_credit_card"]).scan("4111111111111112")
    assert len(matches) == 1
    assert not matches[0].valid


def test_scan_output_stays_non_overlapping() -> None:
    text = "1234 5678 9012 3456 4111111111111111 and DE00 0000 0000 192.168.1.20"
    matches = Scrubber().scan(text)
    for a, b in zip(matches, matches[1:], strict=False):
        assert a.end <= b.start
    assert any(m.valid and m.value == "4111111111111111" for m in matches)


def test_validate_false_keeps_old_behaviour() -> None:
    s = Scrubber(detectors=["intl_credit_card"], validate=False)
    assert s.clean("4111111111111112") == "{{CREDIT_CARD}}"


def _m(start: int, end: int, valid: bool) -> Match:
    return Match(name="x", token="X", start=start, end=end, value="v", valid=valid)


def test_merge_invalid_drops_overlaps() -> None:
    valid = [_m(5, 10, True), _m(20, 25, True)]
    invalid = [_m(0, 3, False), _m(2, 6, False), _m(8, 12, False), _m(12, 15, False)]
    invalid += [_m(14, 18, False), _m(24, 30, False), _m(30, 31, False)]
    merged = _merge_invalid(valid, invalid)
    assert [(m.start, m.end) for m in merged] == [(0, 3), (5, 10), (12, 15), (20, 25), (30, 31)]
