import re
from pathlib import Path

import piigex

PYPROJECT = Path(__file__).resolve().parent.parent / "pyproject.toml"


def test_version_matches_pyproject():
    text = PYPROJECT.read_text(encoding="utf-8")
    m = re.search(r"^version = \"([^\"]+)\"", text, re.MULTILINE)
    assert m is not None
    expected = m.group(1)
    assert piigex.__version__ == expected


def test_version_is_pep440_like():
    assert re.match(r"^\d+\.\d+\.\d+", piigex.__version__)


def test_public_api_exports():
    assert set(piigex.__all__) == {
        "Match",
        "Scrubber",
        "TokenMap",
        "TranscriptRedactor",
        "TranscriptResult",
        "clean",
        "clean_json",
        "restore",
        "scan",
        "scan_json",
    }
    for name in piigex.__all__:
        assert hasattr(piigex, name)


def test_token_map_is_the_tokens_class():
    from piigex.tokens import TokenMap

    assert piigex.TokenMap is TokenMap
