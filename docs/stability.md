# Stability policy

This page says what you can rely on across the 1.x releases of piigex. Anything listed
as stable changes in a breaking way only in 2.0. Anything listed as not stable may
change in a minor release, and the CHANGELOG always says so.

## Stable in 1.x

### Python API

- The names in `piigex.__all__`: `Match`, `Scrubber`, `TokenMap`, `TranscriptRedactor`,
  `TranscriptResult`, `clean`, `clean_json`, `restore`, `scan` and `scan_json`. Their
  documented parameters and return types are stable too.
- `piigex.__version__`.
- The fields of `Match` and of `TranscriptResult`, with its `map_json()` and `to_bytes()`
  methods. The `restored` and `unknown` attributes of the text `restore` returns.
- `piigex.strategies.Hash` and `Mask`, and the `strategy` values listed in
  [api.md](api.md#strategies).
- `piigex.presets.SECRET_DETECTORS` and `is_secret_key`.
- `piigex.detectors.get_registry`, `get_detectors` and `register`.
- `piigex.detectors.base.Detector`, with the attributes and methods documented in
  [extending.md](extending.md), except `retreat`. A minor release may add new optional
  attributes that have defaults.

### Detector and token names

- Detector names such as `es_dni` and token names such as `ES_DNI` stay the same. A
  detector is removed only after a deprecation release.
- The transcript token kinds `PERSON`, `USER` and `HOST` are stable, and so are the
  `kind` values in a map.

### Token format and pseudonyms

- The token format is stable: `{{TOKEN_n}}`, `{{TOKEN_<hex>}}` and the `token_format`
  parameter.
- The number a counter token gets is not stable. It follows the order in which values
  are found, and what is found may change.
- A `Hash` digest depends on the key, `length`, the matched text and the detector's
  digest form. Secrets, `value_group` detectors and key-aware detectors hash the text
  exactly as written. Emails and IP addresses hash the normalised text with its
  separators. Other detectors hash the compact form, letters and digits only. See
  [api.md](api.md#strategies) for the details.
- A digest stays the same across 1.x for the same matched text and digest form, on the
  same Python minor version.
- For text outside ASCII a digest can differ between Python versions. Unicode
  normalisation follows the Unicode data of the Python that runs it.
- A release that changes a match span, a digest form or the fold table says so under
  Changed in the CHANGELOG.

### Map format

The map format arrived in 0.9.0. A map has `"piigex_map": 1` and a `tokens` object.
Each token entry has a `kind` and a `value`, and person entries also have `aliases`. A
user entry may have `person`, the token of the person its account matches. A map may
also hold `source_encoding` and `piigex_version`.

Every 1.x release:

- writes `"piigex_map": 1`;
- reads maps written by 0.9.0 and by every earlier 1.x release;
- ignores fields it does not know;
- refuses any other `piigex_map` value.

0.1.0 and 0.2.0 wrote no maps.

### Command line and reports

- The commands, flags and exit codes documented in [cli.md](cli.md) and
  [transcript.md](transcript.md).
- The JSON fields that `piigex scan` writes.
- These keys of the transcript report: `audit.failures`, `audit.warnings`, `kept`,
  `encoding`, `notes`, `piigex_version` and `stdnum_version`.
- A report never holds values.

## Not stable

These may change in any minor release. The CHANGELOG always notes the change.

- What is detected, and which label a value gets when two detectors match it. A minor
  release may find more values, through new detectors, new shapes or new name anchors.
  It may also produce fewer false positives.
- A minor release never stops redacting by default a class of values that the previous
  1.x release redacted by default. The one exception is a fix for a false positive,
  which is listed under Changed. Moving a default-on detector to opt-in follows the
  deprecation rule below.
- The names of the report kinds (`failure_kinds`, `warning_kinds` and `tokens`), every
  other count in the report, and the wording of error messages.
- Performance figures.
- Anything whose name starts with `_`, and every module not named on this page.

## Deprecation

Before a stable name or flag is removed in 2.0, it is deprecated for at least one minor
release. In Python, using it raises a `DeprecationWarning`. On the command line, piigex
prints a note on stderr.

## Supported Python versions

piigex supports the Python versions it is tested on in CI: 3.10 to 3.14. Python 3.10
reached its end of life in October 2026. piigex 1.0 still supports it. A later minor
release may drop it, and the CHANGELOG will say so. A patch release never drops a
Python version.

## Security fixes

A security fix may ship in a patch release even when it changes the output. Here a
security fix means a change that redacts a value that was wrongly left in clear.
