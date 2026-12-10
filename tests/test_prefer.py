from __future__ import annotations

import io
import json

import pytest

from piigex import Scrubber
from piigex.cli import main
from piigex.detectors import get_registry

NPI = "1234567893"
RTN = "011000015"
BG_AND_NHS = "9999010180"
CA_BN = "123026635RC0001"


def _names(s: Scrubber, text: str) -> list[str]:
    return [m.name for m in s.scan(text) if m.valid]


# ---------------------------------------------------------------------------
# Default behaviour and region preference
# ---------------------------------------------------------------------------


def test_default_scrubber_labels_npi_as_bg_pnf() -> None:
    # Documents the alphabetical tie-break: bg_pnf sorts before us_npi.
    assert _names(Scrubber(), NPI) == ["bg_pnf"]


def test_prefer_us_labels_npi() -> None:
    assert _names(Scrubber(prefer=["us"]), NPI) == ["us_npi"]


def test_prefer_gb_labels_nhs() -> None:
    reg = get_registry()
    assert reg["bg_pnf"].validate(BG_AND_NHS)
    assert reg["gb_nhs"].validate(BG_AND_NHS)
    s = Scrubber(detectors=["bg_pnf", "gb_nhs", "us_npi"], prefer=["gb"])
    assert _names(s, BG_AND_NHS) == ["gb_nhs"]


def test_prefer_us_labels_rtn() -> None:
    assert _names(Scrubber(detectors=["us_rtn", "fr_siren"], prefer=["us"]), RTN) == ["us_rtn"]


def test_prefer_fr_labels_siren() -> None:
    s = Scrubber(detectors=["us_rtn", "fr_siren"], prefer=["fr"])
    assert _names(s, RTN) == ["fr_siren"]


# ---------------------------------------------------------------------------
# Rank ordering
# ---------------------------------------------------------------------------


def test_region_before_detector_name() -> None:
    assert _names(Scrubber(prefer=["us", "bg_pnf"]), NPI) == ["us_npi"]


def test_detector_name_before_region() -> None:
    assert _names(Scrubber(prefer=["bg_pnf", "us"]), NPI) == ["bg_pnf"]


def test_detector_name_entry_alone() -> None:
    assert _names(Scrubber(prefer=["us_npi"]), NPI) == ["us_npi"]


def test_equal_rank_keeps_alphabetical_order() -> None:
    s = Scrubber(detectors=["bg_pnf", "gb_nhs", "us_npi"], prefer=["bg", "gb"])
    assert _names(s, BG_AND_NHS) == ["bg_pnf"]
    s = Scrubber(detectors=["gb_nhs", "gb_utr"], prefer=["gb"])
    plain = Scrubber(detectors=["gb_nhs", "gb_utr"])
    assert _names(s, BG_AND_NHS) == _names(plain, BG_AND_NHS)


# ---------------------------------------------------------------------------
# Longest match dominates
# ---------------------------------------------------------------------------


def test_prefer_never_lets_shorter_match_win() -> None:
    # ca_bn spans 15 characters; fr_siren matches the 9-digit prefix.
    s = Scrubber(detectors=["ca_bn", "fr_siren"], prefer=["fr"])
    matches = [m for m in s.scan(CA_BN) if m.valid]
    assert [m.name for m in matches] == ["ca_bn"]
    assert matches[0].end == len(CA_BN)


def test_prefer_never_lets_shorter_match_win_validate_false() -> None:
    s = Scrubber(detectors=["ca_bn", "fr_siren"], prefer=["fr_siren"], validate=False)
    assert [m.name for m in s.scan(CA_BN)] == ["ca_bn"]


def test_prefer_validate_false_breaks_equal_length_tie() -> None:
    s = Scrubber(detectors=["us_rtn", "fr_siren"], prefer=["us"], validate=False)
    assert [m.name for m in s.scan(RTN)] == ["us_rtn"]
    assert [m.name for m in s.scan("011000014")] == ["us_rtn"]


def test_prefer_does_not_override_validity_filter() -> None:
    # 011000014 fails the RTN checksum; with prefer=["us"] the invalid us_rtn
    # candidate must not beat a valid one. Neither is valid here, so the
    # invalid us_rtn match is returned and left unredacted.
    s = Scrubber(detectors=["us_rtn", "fr_siren"], prefer=["us"])
    assert s.clean("011000014") == "011000014"
    s = Scrubber(detectors=["bg_pnf", "us_npi"], prefer=["us"])
    assert _names(s, BG_AND_NHS) == ["bg_pnf"]


# ---------------------------------------------------------------------------
# Neutral inputs
# ---------------------------------------------------------------------------


def test_regions_us_excludes_bg_pnf() -> None:
    assert _names(Scrubber(regions=["us"]), NPI) == ["us_npi"]


def test_unknown_entries_raise() -> None:
    with pytest.raises(ValueError, match=r"in prefer: 'nope_detector', 'zz'$"):
        Scrubber(prefer=["zz", "nope_detector"])
    with pytest.raises(ValueError, match=r"in prefer: 'zz'$"):
        Scrubber(prefer=["zz", "us"])


@pytest.mark.parametrize("prefer", [None, []])
def test_empty_prefer_matches_default(prefer: list[str] | None) -> None:
    text = f"npi {NPI} rtn {RTN} bn {CA_BN} nhs {BG_AND_NHS}"
    assert Scrubber(prefer=prefer).scan(text) == Scrubber().scan(text)
    assert Scrubber(prefer=prefer).clean(text) == Scrubber().clean(text)


def test_prefer_does_not_enable_detectors() -> None:
    s = Scrubber(detectors=["bg_pnf"], prefer=["us"])
    assert _names(s, NPI) == ["bg_pnf"]


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _run_cli(args: list[str], stdin: str, monkeypatch: pytest.MonkeyPatch) -> str:
    out = io.StringIO()
    monkeypatch.setattr("sys.argv", ["piigex", *args])
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    monkeypatch.setattr("sys.stdout", out)
    main()
    return out.getvalue()


def test_cli_scan_prefer_us(monkeypatch: pytest.MonkeyPatch) -> None:
    out = json.loads(_run_cli(["scan", "--prefer", "us"], NPI, monkeypatch))
    assert [m["name"] for m in out if m["valid"]] == ["us_npi"]


def test_cli_scan_prefer_list(monkeypatch: pytest.MonkeyPatch) -> None:
    out = json.loads(_run_cli(["scan", "--prefer", "bg_pnf, us"], NPI, monkeypatch))
    assert [m["name"] for m in out if m["valid"]] == ["bg_pnf"]


def test_cli_scan_without_prefer(monkeypatch: pytest.MonkeyPatch) -> None:
    out = json.loads(_run_cli(["scan"], NPI, monkeypatch))
    assert [m["name"] for m in out if m["valid"]] == ["bg_pnf"]


def test_cli_scrub_prefer(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _run_cli(["scrub", "--prefer", "us"], NPI, monkeypatch) == "{{US_NPI}}"
