# piigex documentation

A small PII detection and redaction library for structured identifiers. It uses
regex plus checksum validation. No ML, no NLP, no large dependencies.

- [Quickstart](#quickstart): three-line examples for the common cases.
- [Coverage](coverage.md): every detector grouped by region, with default and opt-in status.
- [Python API](api.md): `Scrubber`, `clean`, `scan`, `clean_json`, `scan_json`, `Match`,
  `TokenMap`, `restore` and `TranscriptRedactor`, plus the `Mask` and `Hash` strategies
  and the secrets preset.
- [Transcripts](transcript.md): redact an AI chat transcript (Claude Code, Codex, ChatGPT,
  Claude.ai, plain text) with stable tokens for people, accounts and hosts, then restore
  replies from a local map.
- [Command-line interface](cli.md): `piigex scrub`, `piigex scan`, `piigex transcript`
  and `piigex restore`, with stdin and JSON modes, `-o` output files and `--map` token maps.
- [Extending](extending.md): how to add a detector for a new identifier or region.
- [Benchmarks](benchmarks.md): how to measure throughput, and the numbers from the last run.
- [Stability policy](stability.md): what stays the same across 1.x releases, what may
  change in a minor release, and the supported Python versions.

## When to use piigex

Reach for piigex when you need to detect or redact structured personal
identifiers in free text or JSON payloads:

- Sanitising chatbot input before it goes to an LLM.
- Scrubbing application logs.
- Redacting customer-support transcripts.
- Quick GDPR-aware data masking in pipelines.

piigex detects values whose shape is fully specified: tax IDs, social security
numbers, IBANs, BICs, credit cards, email addresses, IP addresses, MAC addresses.
The core detectors do not detect names, organisations, addresses, or other free-form
sensitive content. For that, use a NER-based tool such as
[Microsoft Presidio](https://microsoft.github.io/presidio/).
[Transcript mode](transcript.md) does find names, but only those with an anchor such
as "my name is" or a git author line.

## Quickstart

```python
from piigex import clean, scan

clean("Send payment to ES91 2100 0418 4502 0005 1332 by Friday")
# -> "Send payment to {{IBAN}} by Friday"

scan("IBAN: DE89370400440532013000")
# -> [Match(name='intl_iban', token='IBAN', start=6, end=28,
#           value='DE89370400440532013000', valid=True, path='')]
```

JSON payloads:

```python
import piigex

piigex.clean_json({
    "user": {"email": "alice@example.com", "iban": "GB29NWBK60161331926819"},
    "amount": 100,
})
# -> {"user": {"email": "{{EMAIL}}", "iban": "{{IBAN}}"}, "amount": 100}
```

Command line:

```sh
echo "DNI 12345678Z and IBAN GB29NWBK60161331926819" | piigex scrub
# -> DNI {{ES_DNI}} and IBAN {{IBAN}}
```

For region-scoped scrubbing, stable tokens, persistent token maps, and
non-validating shape-only mode, see [the Python API reference](api.md).

Secrets: the `secrets_*` detectors find API keys, tokens, private keys, passwords
in URLs and command-line arguments, and credential assignments. They are off for a plain `Scrubber`; turn them
on with `Scrubber(detectors=list(SECRET_DETECTORS))` from `piigex.presets`. See
[Secrets preset](api.md#secrets-preset).

Strategies: `strategy=` picks what replaces a match: a `{{TOKEN}}` (the default),
a mask that keeps the last characters, a keyed hash, or your own callable. See
[Strategies](api.md#strategies).

Context keywords: when two detectors accept the same value, a keyword such as
"PESEL" just before it picks the label. See
[Label collisions](api.md#label-collisions).

Reversible clean: pass a `TokenMap` with `stable_tokens=True`, keep `to_map()`
local, and `restore` puts the original values back into a reply that quotes the
tokens. See [`TokenMap`](api.md#tokenmap).

## Design

- Pure regex for detection. Patterns are pre-compiled at module import. Each
  pattern's parse tree gives a cheap entry condition. Short lane regexes find
  candidate starts, the full patterns run only there, then the longest validated
  match wins.
- Checksum validation by default. Validators delegate to `python-stdnum` where it
  covers the spec, and are hand-rolled otherwise (with the algorithm spec linked
  from the detector module).
- Country-agnostic layout. Detectors live under `src/piigex/detectors/<iso2>/`.
  Adding a region means adding modules in the right folder. See [extending](extending.md).
- One runtime dependency: `python-stdnum`.
