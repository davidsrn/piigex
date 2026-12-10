from __future__ import annotations

import re
from abc import ABC, abstractmethod
from typing import ClassVar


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
    # With validate=True, a failing candidate is cut back to its longest valid
    # form that ends right before one of these separators (docs/extending.md).
    _retreat_seps: ClassVar[str] = ""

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
