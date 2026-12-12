# Adding a new detector

Detectors live under `src/piigex/detectors/<iso2>/` (or `intl/` for
cross-border identifiers). Each detector is a single Python module that
defines a class and registers an instance of it.

This page walks through adding `xx_example`. The same checklist applies to a
new country or to a new identifier inside one that already exists.

## 1. Pick a directory

ISO 3166-1 alpha-2 lowercase. If the country doesn't exist yet, create the
directory and an empty `__init__.py`:

```sh
mkdir -p src/piigex/detectors/xx
touch src/piigex/detectors/xx/__init__.py
```

`intl/` is reserved for identifiers that aren't tied to one country (IBAN,
BIC, credit card, email, IP addresses, MAC, EU VAT, E.164 phone numbers).

## 2. Write the detector module

```python
# src/piigex/detectors/xx/example.py
from __future__ import annotations

import re

from stdnum.xx import example as _stdnum  # if stdnum covers it

from piigex.detectors import register
from piigex.detectors.base import Detector


class ExampleDetector(Detector):
    # stdnum.xx.example - https://arthurdejong.org/python-stdnum/doc/.../stdnum.xx.example
    # Format: <describe shape>
    # Checksum: <describe algorithm or link the spec>
    name = "xx_example"
    token = "XX_EXAMPLE"
    region = "xx"
    feasibility = "high"        # see docs/coverage.md
    default_enabled = True      # opt-in detectors set this False
    context = ("example", "example number")  # optional, see "Context keywords"

    pattern = re.compile(
        r"(?<![A-Za-z0-9])"
        r"[A-Z]{2}\d{6}"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        return bool(_stdnum.is_valid(candidate))

    def normalize(self, candidate: str) -> str:
        return str(_stdnum.compact(candidate))


register(ExampleDetector())
```

### Pattern guidelines

- Always pre-compile. Call `re.compile(...)` at module import time.
- Use `re.ASCII` unless you genuinely need Unicode semantics. The combined
  engine rejects detectors that use unsupported flags like `IGNORECASE`,
  `DOTALL`, or `MULTILINE`. Spell the alternatives out explicitly instead.
- Backreferences (`\1`, `(?P=name)`), conditionals (`(?(1)...)`) and global
  inline flags (`(?a)`) work, but the engine then has to search the pattern on
  its own instead of together with the others, which is slower.
- Anchor with lookarounds, not whitespace. Use `(?<!\d)` / `(?!\d)` for numeric
  IDs and `(?<![A-Za-z0-9])` / `(?![A-Za-z0-9])` for mixed alphanumeric.
  Consuming a leading space would shift the reported span.
- Use bounded quantifiers only. Avoid `+` and `*` on alternations so worst-case
  scan time stays linear.

### Validator guidelines

- Delegate to `python-stdnum` when it covers the spec. Use `is_valid()`, not
  `validate()` (which raises on invalid input).
- For hand-rolled checksums, link the spec in a comment header so reviewers
  can audit the algorithm against the source.
- If `validate()` or `validate_keyed()` raises an exception, the engine treats
  the value as valid and redacts it, so a crashing check never leaves a value
  visible. A validator that raises is still a bug: it over-redacts. Catch
  `ValueError` inside `int()` calls and return `False` instead. If
  `normalize()` raises, stable tokens use the raw value.
- Validators must be pure functions of the candidate. The engine checks each
  distinct value once per scan and reuses the result. With `validate=False` it
  only validates the candidate that wins at each position.
- Validators may receive folded candidates. The main scan matches on a folded
  copy of the text (see [the API notes](api.md#folded-characters-and-separators)),
  so `validate()` sees `4111 1111 1111 1111` where the text has no-break spaces
  and ASCII digits where it has Arabic-Indic or full-width ones, with zero-width
  characters removed. `normalize()` gets the folded value too. `Match.value` and
  the offsets still refer to the original text. A pattern that relies on a no-break
  space or a full-width character still matches: when the text holds a foldable
  character the engine also scans the original text and keeps what that scan
  finds outside the folded matches.
- Retreat is internal, and only `intl_iban` uses it. A detector that sets the
  private `_retreat_seps` class attribute to a string of separators gets, with
  `validate=True`, its failing candidate replaced by the longest shorter match that
  ends between a letter or digit and one of those separators and passes `validate()`.
  This lets a grouped pattern take an extra group (`... 1332 AND`) without leaving
  the valid value in clear.

### Redacting part of a match with `value_group`

Python's `re` only allows fixed-width lookbehind, so a pattern sometimes has
to consume context it should not redact, such as the key in `DB_PASSWORD=...`.
Set `value_group` to the name of a group in your pattern and the engine
reports only that group: `Match.start`, `Match.end` and `Match.value` cover
the group, `validate` receives the group text, and `clean()` keeps the rest
of the match as written. `Scrubber` raises `ValueError` if the pattern has no
group of that name. A match where the group did not take part is skipped.

These detectors stay out of the combined regex. They run in a second pass
over the whole text, after the main scan, so the main scan still sees
everything inside the key text and inside rejected values. After a rejected
value the search resumes at the start of that value. On an overlap the
main-scan match keeps its label, with two exceptions. A redactable value wins
when it covers every redactable match it overlaps and is longer than each of
them. On an identical span, `prefer` decides. When the main match keeps its
label, the parts of the value outside it are still redacted under the value's
token. Matches that `clean()` would skip never block a value.

A detector can also claim JSON values by their dict key. Set
`key_aware = True` and override `match_key(key)` and, if needed,
`validate_keyed(value)`. `clean_json` and `scan_json` then treat a value under
a matching key as a whole match. `secrets_assignment` is the example.

### Context keywords

`context` is an optional tuple of keywords that name the identifier, such as
`("npi", "national provider")` on `us_npi`. It defaults to `()`. The engine
reads it only when your detector and another one match the same span and both
pass validation (or both fail it, or `validate=False` is set). It then labels
the value after the detector whose keyword ends nearest before it, within 48
characters on the same line. Without a keyword in range, `prefer` and
alphabetical order decide as before. On its own, context only changes the label:
it never makes a value valid, never changes a span and never enables a detector.
`needs_context` (below) is the one exception.

Matching ignores case. A space in a keyword also matches a run of `-`, `_` or
`.`, so `"t c kimlik"` finds `T.C. Kimlik No`. A letter or digit right before
the keyword, or a letter right after it, blocks the hit. A digit after it does
not, so `PNF1234567893` counts for `"pnf"`. Keywords may use any script
(`"лнч"`, `"isikukood"`).

`Scrubber` raises `ValueError` naming the detector when `context` is not a
tuple, or when a keyword is empty, is not lowercase, is longer than 40
characters, or has whitespace other than single spaces between words.
`context` on a `value_group` or `key_aware` detector is ignored.

### Gating a shape on a keyword with `needs_context`

Some shapes are also ordinary words. A BIC made only of letters (`DEUTDEDB`) is
spelled like `DATABASE` or `USERNAME`. `needs_context` is an optional compiled
pattern. When a candidate's value fullmatches it, the candidate counts only if
one of the detector's own `context` keywords ends within 48 characters before it
on the same line, or if `clean_json` or `scan_json` found the text under a dict
key that the same keywords match (`bic_code`, but not `bicCode`). Otherwise the
candidate is dropped before validation, as if the pattern had not matched:
other detectors at the same place still compete, and `scan()` does not report
it as invalid. The gate applies with `validate=False` too, and in both the
folded scan and the scan of the original text.

```python
class BicDetector(Detector):
    context = ("bic", "swift", "bank", "iban")
    needs_context = re.compile(r"[A-Z]{8}(?:[A-Z]{3})?", re.ASCII)
```

Values the gate pattern does not fullmatch (`CITIUS33`) are matched as usual.
`Scrubber` raises `ValueError` naming the detector when `needs_context` is set
with an empty `context`, when the pattern has any flag other than `re.ASCII`,
or when the detector has a `value_group`. Unlike plain `context`, a gate does
decide whether a value is found, so keep the pattern narrow.

Pick keywords from the identifier's official name and its usual
abbreviations, in English and in the local language. A keyword outranks
`prefer`, so a single word that is also an everyday word in some covered
language relabels values in ordinary chat: "btw" in English, "nip" in "nip
over", "cpr" in "got CPR". Leave such words out, or use them only inside a
phrase such as `"btw nummer"` or `"numer nip"`. `"id"`, `"no"`, `"nr"`,
`"tax"` and `"number"` are too broad on their own as well. A test checks
single-word keywords against the common-word lists in
`piigex/transcript/lexicon.py`. If your detector accepts values another detector also accepts,
run `python scripts/collisions.py` to regenerate
[docs/collisions.md](collisions.md). A test fails when a detector listed there
has no `context`.

### `feasibility` and `default_enabled`

| Feasibility | Default | Examples |
|---|---|---|
| `high` | usually `True` | IBAN, DNI, NIR, CNP. Distinctive shape plus a strong checksum |
| `medium` | usually `False` | passports (shape-only), phone numbers, French CNI |
| `low` | `False` | reserved for future detectors with high false-positive risk |

The default Scrubber uses `min_feasibility="medium"`, which includes both
`high` and `medium` detectors. The flag that actually keeps a detector off by
default is `default_enabled=False`. The feasibility tier is informational and
lets the user opt out broadly with `min_feasibility="high"`.

## 3. Write tests

Create `tests/test_xx.py` with the five test types every other detector
includes:

1. Positive: 5+ valid examples taken from a public spec or Wikipedia test
   vectors. Never real PII.

   ```python
   VALID_EXAMPLES = ["AB123456", "CD789012", ...]
   ```

2. Negative: 5+ strings that match the shape but fail the checksum. Verify
   they are rejected with `validate=True` and accepted with `validate=False`.

3. Embedded: the identifier surrounded by punctuation and natural language.
   Check the `match.start` and `match.end` spans.

4. Cross-region isolation: a similar-shaped identifier from another region
   must not match this detector when called in isolation
   (`Scrubber(detectors=["xx_example"])`).

5. Stable token: the same value twice produces the same suffix, and
   normalised equivalents (spaced vs compact, mixed case) produce the same
   suffix.

Use the existing test files as templates. `tests/test_iban.py` is the most
complete reference. `tests/test_es.py` shows the multi-detector country
layout.

## 4. Add a default-scrubber regression entry

Append one row to the `DEFAULT_VECTORS` list in
[tests/test_default_scrubber_integration.py](../tests/test_default_scrubber_integration.py).
This is the test that would have caught the shadowing bug fixed before 0.2.0.
Every new detector must include an entry so future contributors cannot break
existing detectors by adding overlapping patterns.

```python
DEFAULT_VECTORS = [
    ...,
    ("xx_example", "AB123456"),  # valid per stdnum.xx.example test data
]
```

If your detector legitimately validates a value that another existing
detector also validates (same algorithm, or your detector is a special case
of an EU VAT), add the entry to `AMBIGUOUS_VECTORS` instead of
`DEFAULT_VECTORS`.

## 5. Run the suite

```sh
python -m pytest -q
python -m mypy --strict src
python -m ruff check src tests
python -m ruff format --check src tests
```

All four must pass. CI runs the same on push.

## 6. Regenerate the coverage page

```sh
python scripts/gen_coverage.py > docs/coverage.md
```

Commit the regenerated file alongside the detector. Reviewers diff this to
confirm the new detector landed in the right region with the right
default/feasibility flags.

For a new region, first add the country name to `REGION_NAMES` in
`scripts/gen_coverage.py`, then add a row for the region to the coverage table
in `README.md` and update the detector and region counts in the summary above
the table.

## 7. CHANGELOG

Add a one-line entry under `## [Unreleased]` in
[CHANGELOG.md](../CHANGELOG.md):

```markdown
### Added
**XX (Example Country)**
- `xx_example` - Brief description (format, checksum, via python-stdnum.xx.example)
```
