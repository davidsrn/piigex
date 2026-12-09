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


def test_scan_sorted_and_non_overlapping_on_random_text() -> None:
    import random

    rng = random.Random(1234)
    pieces = ["4111111111111111", "4111111111111112", "DE00 0000 0000", "192.168.1.20", "AB12 "]
    pieces += ["12345678Z", "ana.ruiz@example.com", " ", "-", "0", "x", "1234 "]
    s = Scrubber()
    for _ in range(300):
        text = "".join(rng.choice(pieces) for _ in range(rng.randint(1, 12)))
        matches = s.scan(text)
        for a, b in zip(matches, matches[1:], strict=False):
            assert a.start <= b.start
            assert a.end <= b.start


def test_validate_false_scan_unchanged_shape() -> None:
    s = Scrubber(detectors=["intl_credit_card"], validate=False)
    matches = s.scan("4111111111111112 and 4111111111111111")
    assert [(m.value, m.valid) for m in matches] == [
        ("4111111111111112", False),
        ("4111111111111111", True),
    ]


def test_invalid_match_kept_after_valid_one() -> None:
    matches = Scrubber(detectors=["intl_credit_card"]).scan("4111111111111111 4111111111111112")
    assert [(m.value, m.valid) for m in matches] == [
        ("4111111111111111", True),
        ("4111111111111112", False),
    ]


def test_valid_match_inside_invalid_span_is_found() -> None:
    s = Scrubber(detectors=["intl_iban", "intl_ipv4"])
    out = s.clean("DE00 0000 0000 192.168.1.20")
    assert "192.168.1.20" not in out


def test_prefer_with_invalid_best_candidate() -> None:
    s = Scrubber(prefer=["us"])
    out = s.clean("1234 5678 9012 3456 4111111111111111")
    assert "4111111111111111" not in out


def test_merge_invalid_zero_length_entries() -> None:
    valid = [_m(5, 5, True), _m(6, 8, True)]
    invalid = [_m(5, 5, False), _m(4, 6, False), _m(8, 8, False)]
    merged = _merge_invalid(valid, invalid)
    starts = [(m.start, m.end, m.valid) for m in merged]
    assert (5, 5, True) in starts and (6, 8, True) in starts
    for a, b in zip(merged, merged[1:], strict=False):
        assert a.end <= b.start
