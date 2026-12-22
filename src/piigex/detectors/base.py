from __future__ import annotations

import re
from abc import ABC, abstractmethod
from collections.abc import Callable
from typing import Any, ClassVar

# How far a value_group value is read, and where a line ends.
VALUE_CAP = 4096
EOL = re.compile(r"[\r\n]")


class Detector(ABC):
    name: ClassVar[str]
    token: ClassVar[str]
    pattern: ClassVar[re.Pattern[str]]
    region: ClassVar[str]
    feasibility: ClassVar[str]
    default_enabled: ClassVar[bool]
    value_group: ClassVar[str | None] = None
    key_aware: ClassVar[bool] = False
    context: ClassVar[tuple[str, ...]] = ()
    # A candidate whose value fullmatches needs_context counts only when one of
    # the context keywords sits before it on the line, or names its JSON key.
    needs_context: ClassVar[re.Pattern[str] | None] = None
    # With validate=True, a failing candidate is cut back to its longest valid
    # form that ends right before one of these separators (docs/extending.md).
    _retreat_seps: ClassVar[str] = ""
    # A match may be made of the groups of two numbers. A valid value that starts at one
    # of its groups and ends after it is then redacted too.
    _may_cut: ClassVar[bool] = False

    @abstractmethod
    def validate(self, candidate: str) -> bool: ...

    def normalize(self, candidate: str) -> str:
        return candidate.lower().replace(" ", "").replace(".", "").replace("-", "")

    def match_key(self, key: str) -> bool:
        # key_aware detectors: does this JSON dict key name the detector's data?
        return False

    def validate_keyed(self, value: str) -> bool:
        # key_aware detectors: validate a JSON value found under a matching key.
        return self.validate(value)

    def _value_spans(
        self, text: str, m: re.Match[str], check: Callable[[str], bool], memo: dict[str, Any]
    ) -> list[tuple[int, int, bool, bool]]:
        # value_group detectors: (start, end, valid, shown) for each value in the
        # match m. check validates a value; a value that is not valid is searched
        # again, and only shown values are reported. memo is one dict per scan of
        # text for this detector, for state read forward across its matches.
        g = self.value_group
        if g is None or m.group(g) is None:
            return []
        s, e = m.span(g)
        return [(s, e, check(text[s:e]), True)]
