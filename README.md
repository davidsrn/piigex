# piigex

[![tests](https://img.shields.io/github/actions/workflow/status/davidsrn/piigex/ci.yml?branch=main&logo=github&label=tests)](https://github.com/davidsrn/piigex/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/piigex)](https://pypi.org/project/piigex/)
[![Python](https://img.shields.io/pypi/pyversions/piigex)](https://pypi.org/project/piigex/)
[![license](https://img.shields.io/github/license/davidsrn/piigex)](https://github.com/davidsrn/piigex/blob/main/LICENSE)

A small PII detection and redaction library for structured identifiers. It uses regex
plus checksum validation. It needs no ML model or NLP pipeline, and its only runtime
dependency is `python-stdnum`.

Use it to redact AI transcripts, sanitize chatbot input before it hits an LLM, or scrub
logs and customer support text. It has 129 detectors for identifiers from 42 countries,
plus international and secrets detectors. See [Coverage](#coverage).

---

## Redacting AI transcripts

The main use case: share a Claude Code, Codex, ChatGPT or Claude.ai transcript without
sharing who you are, and keep who said what. `piigex transcript` runs on your machine and
keeps roles and structure intact. The same person gets the same `{{PERSON_n}}` token in
every turn, OS accounts and host names in paths and prompts become `{{USER_n}}` and
`{{HOST_n}}`, and IDs and pasted API keys get numbered tokens.

```sh
piigex transcript in.jsonl -o out.jsonl --map map.json
piigex restore reply.txt --map map.json
```

Only `out.jsonl` leaves the machine. `map.json` holds the original values and stays
local. When an AI reply quotes the tokens, `piigex restore` puts the real values back.
Nothing is sent anywhere: there is no network call and no model.

Names are found from anchors such as "my name is", greetings, speaker labels, identity
lines (`Ana Ruiz <ar@example.com>`, mail headers, git author and blame lines, CSV and YAML
contact fields) and `--name`, not by a language model. The anchor phrases are available in
several languages: see [docs/transcript.md](docs/transcript.md#languages). The same page
lists what is and is not redacted. A name with no anchor stays in clear, so pass the
people you already know with `--names-file`; `--keep` stops a place or product such as
"Costa Rica" from being taken for a person.

---

## Quickstart

```python
from piigex import clean, scan

clean("Send payment to ES91 2100 0418 4502 0005 1332 by Friday")
# -> "Send payment to {{IBAN}} by Friday"

scan("IBAN: DE89370400440532013000")
# -> [Match(name='intl_iban', token='IBAN', start=6, end=28,
#           value='DE89370400440532013000', valid=True, path='')]

# Fine-grained control
from piigex import Scrubber
s = Scrubber(regions=["es", "intl"], stable_tokens=True)
s.clean("DNI 12345678Z and card 4111 1111 1111 1111")
# -> "DNI {{ES_DNI_1}} and card {{CREDIT_CARD_1}}"
```

---

## JSON / dict payloads

`clean_json` and `scan_json` walk nested dicts, lists, and tuples. They only touch
string values; keys, numbers, booleans, and the overall structure are left untouched,
except 4+ digit values under credential keys when `secrets_assignment` is on.
`scan_json` returns each `Match` with a dotted `path` showing where the PII was found.

```python
import piigex

payload = {
    "user": {"email": "alice@example.com", "iban": "GB29NWBK60161331926819"},
    "amount": 100,
}

piigex.clean_json(payload)
# -> {"user": {"email": "{{EMAIL}}", "iban": "{{IBAN}}"}, "amount": 100}

for m in piigex.scan_json(payload):
    print(f"{m.path}: {m.name}")
# user.email: intl_email
# user.iban: intl_iban
```

The CLI exposes the same behaviour with `--json`:

```sh
cat payload.json | piigex scrub --json
cat payload.json | piigex scan  --json    # match list with "path" field
```

---

## Masks, pseudonyms and reversible clean

`strategy` chooses what replaces a match. The default is a `{{TOKEN}}`.

```python
from piigex import Scrubber
from piigex.strategies import Hash

Scrubber(strategy="mask").clean("card 4111 1111 1111 1111")
# -> "card **** **** **** 1111"
Scrubber(strategy=Hash(key=b"sixteen byte key")).clean("DNI 12345678Z")
# -> "DNI {{ES_DNI_f0369c07c964}}"
Scrubber(strategy=lambda m: f"<{m.name}>").clean("DNI 12345678Z")
# -> "DNI <es_dni>"
```

A mask keeps the last characters visible, so it is not anonymisation. A keyed hash is a
pseudonym: anyone with the key can try candidates, so keep the key secret. A callable
gets the `Match` and returns the text. Details are in [docs/api.md](docs/api.md#strategies).

`clean` can also be reversed. Pass a `TokenMap`, keep `to_map()` local, and `restore`
puts the values back:

```python
from piigex import Scrubber, TokenMap, restore

tm = TokenMap()
out = Scrubber(stable_tokens=True).clean("DNI 12345678Z", token_map=tm)
# out == "DNI {{ES_DNI_1}}"
restore("Reply about " + out, tm.to_map())
# -> "Reply about DNI 12345678Z"
```

On the command line, `piigex scrub -o shared.log --map shared.map.json < app.log` writes
the same map, and `piigex restore` reads it. See [docs/cli.md](docs/cli.md).

## Secrets

The `secrets_*` detectors catch API keys, tokens, private keys, passwords in URLs and in
command-line arguments, and `KEY=value` assignments. They are off for a plain `Scrubber` and on in `piigex
transcript`. Turn them on with the preset:

```python
from piigex import Scrubber
from piigex.presets import SECRET_DETECTORS

Scrubber(detectors=list(SECRET_DETECTORS)).clean("DB_PASSWORD=hunter22")
# -> "DB_PASSWORD={{SECRETS_ASSIGNMENT}}"
```

## Context keywords for label ties

Some identifiers share a shape, so two detectors can claim the same digits. A keyword
written just before the value, such as "NPI" or "PNF", picks the label. Without one,
`prefer=[...]` or the alphabetical order decides. The value is scrubbed either way.

```python
s = Scrubber(detectors=["us_npi", "bg_pnf"])
s.scan("NPI 1234567893")[0].name   # "us_npi"
s.scan("1234567893")[0].name       # "bg_pnf"
```

See [docs/api.md](docs/api.md) for the keyword rules.

---

## Coverage

129 detectors across 44 regions: 24 EU member states, the United Kingdom, Iceland,
Norway, Switzerland, the United States, Canada, Australia, New Zealand, Argentina,
Brazil, Chile, Mexico, China, India, Israel, South Korea, Turkey and South Africa, plus
international identifiers (IBAN, BIC, credit cards, email, IP and MAC addresses) and
secrets. 93 are on by default. The other 36 (phone numbers, low-risk shape-only IDs,
bare digit IDs with a weak check digit, two Canadian IDs and secrets) are off, since
they produce more false positives. Turn them on by name with `detectors=[...]`.

| Region | Default-on detectors |
|--------|---------------------|
| CA | `ca_sin` |
| ES | `es_dni`, `es_nie`, `es_cif`, `es_nss`, `es_ccc`, `es_referencia_catastral` |
| IT | `it_codice_fiscale`, `it_partita_iva` |
| FR | `fr_nir`, `fr_nif`, `fr_siren`, `fr_siret`, `fr_tva` |
| DE | `de_idnr`, `de_vat`, `de_svnr` |
| PT | `pt_nif`, `pt_cc`, `pt_niss` |
| NL | `nl_bsn`, `nl_btw` |
| BE | `be_nn`, `be_bis`, `be_vat`, `be_eid` |
| AR | `ar_cuit` |
| AU | `au_abn` |
| AT | `at_vnr` |
| BR | `br_cpf`, `br_cnpj` |
| BG | `bg_egn`, `bg_pnf` |
| CL | `cl_rut` |
| CN | `cn_ric` |
| HR | `hr_oib` |
| CZ | `cz_rc`, `cz_dic` |
| DK | `dk_cpr`, `dk_cvr` |
| EE | `ee_ik` |
| FI | `fi_hetu`, `fi_ytunnus` |
| GB | `gb_nhs`, `gb_nino`, `gb_utr`, `gb_vat` |
| GR | `gr_amka` |
| HU | `hu_anum` |
| IS | `is_kennitala` |
| IN | `in_aadhaar`, `in_pan` |
| IE | `ie_pps` |
| LT | `lt_asmens` |
| LV | `lv_pk` |
| MX | `mx_curp`, `mx_rfc` |
| NZ | `nz_ird` |
| NO | `no_fodselsnummer`, `no_mva` |
| PL | `pl_pesel`, `pl_nip`, `pl_regon` |
| RO | `ro_cnp`, `ro_cf` |
| SK | `sk_rc` |
| SI | `si_emso`, `si_maticna` |
| ZA | `za_idnr` |
| KR | `kr_rrn` |
| SE | `se_personnummer`, `se_orgnr` |
| CH | `ch_ahv`, `ch_uid`, `ch_vat` |
| TR | `tr_tckimlik` |
| US | `us_ssn`, `us_ein`, `us_itin`, `us_atin`, `us_ptin`, `us_rtn`, `us_npi`, `us_dea`, `us_mbi` |
| intl | `intl_iban`, `intl_eu_vat`, `intl_bic` (all-letter form needs a keyword), `intl_credit_card`, `intl_email`, `intl_ipv4` (skips `0.0.0.0`, loopback, `255.255.255.255`, netmasks, multicast and reserved), `intl_ipv6`, `intl_mac` (skips all-`0` and all-`f`) |

Countries with VAT coverage only (via `intl_eu_vat`): CY, LU, MT.

The compact 9-digit form of `us_ssn` has no separator or keyword to anchor it, and the
check only rules out a few area, group and serial values. About 89% of random 9-digit
strings pass it (200,000 samples, seed 20261210), so a bare 9-digit number is usually
redacted as an SSN. It is redacted even when the label should be another detector's;
see [docs/collisions.md](docs/collisions.md) for label ties.

Opt-in detectors (default disabled, `feasibility="medium"`):
- Phone: `intl_phone_e164`, `es_phone`, `it_phone`, `fr_phone`, `de_phone`, `pt_phone`, `nl_phone`, `be_phone`, `us_phone`
- Shape-only IDs: `es_passport`, `es_matricula`, `fr_cni`, `pt_passport`, `nl_passport`, `be_ogm_vcs_delimited`, `us_passport`
- Canada: `ca_bn`, `ca_bc_phn`
- Bare digit IDs with a weak check digit: `au_tfn`, `au_acn`, `no_orgnr`, `il_idnr`
- Secrets (`feasibility="high"`): `secrets_aws_access_key`, `secrets_github_token`,
  `secrets_gitlab_token`, `secrets_slack_token`, `secrets_stripe_key`,
  `secrets_anthropic_key`, `secrets_openai_key`, `secrets_google_api_key`, `secrets_jwt`,
  `secrets_private_key`, `secrets_vendor_token` (Hugging Face, npm, PyPI, Vault and other
  prefixed tokens), `secrets_url_credentials`, `secrets_cli_password`,
  `secrets_assignment`. These catch API keys, tokens, PEM and PGP private keys, passwords
  in URLs and in command-line arguments (`--password x`, `curl -u user:x`), and
  assignments whose key names a credential (`KEY=value`, `KEY: value`,
  `key := "value"`, `"key": "value"`, `'key' => 'value'`).
  `secrets_url_credentials` replaces only `user:password`, `secrets_cli_password` only the
  password and `secrets_assignment` only the value, so `DB_PASSWORD=hunter22` becomes
  `DB_PASSWORD={{SECRETS_ASSIGNMENT}}`. With `secrets_assignment` on, `clean_json` and
  `scan_json` also treat a whole value under a credential-named dict key as a secret,
  so `{"password": "hunter 22"}` becomes `{"password": "{{SECRETS_ASSIGNMENT}}"}`. The
  full list is in `piigex.presets.SECRET_DETECTORS`:
  `Scrubber(detectors=list(SECRET_DETECTORS))`.

Enable them by name: `Scrubber(detectors=["us_phone", "us_passport", ...])`. They
stay off by default because phone numbers and shape-only IDs are noisier, and a
bare 8- or 9-digit number with a mod-10 or mod-11 check passes by chance far too
often: about 89% of valid 9-digit TFNs and ACNs also pass `us_ssn`, and every valid
compact Israeli ID number is also a valid `fr_siren`. The
`regions` and `min_feasibility` parameters only narrow the default set, so they
cannot enable a `default_enabled=False` detector on their own.

The internals are country-agnostic, so adding a new region means dropping detector
modules under `src/piigex/detectors/<iso2>/`.

---

## Comparison

Install sizes are how much site-packages grows when each library goes into a clean
Python 3.13 venv, bytecode included, measured with `du` on 2026-12-12 (piigex 1.2.0 on
2026-12-22, without the disk blocks of the directories themselves). Presidio's default
analyzer also needs the spaCy model `en_core_web_lg`, a separate download of about 560 MB.

| Library | Approach | Net install size | Country-specific IDs | Requires ML |
|---------|----------|------------------|----------------------|-------------|
| **piigex** 1.2.0 | regex + checksum | **~8 MB** | 98 from 42 countries (85 on by default) | No |
| commonregex 1.5.4 | regex only | ~40 KB | None | No |
| piiregex 0.0.2 | regex only | ~40 KB | None | No |
| scrubadub 2.0.1 | regex + optional NLP | ~340 MB | 5: US SSN and four UK IDs (SSN on by default) | Optional |
| Presidio analyzer 2.2.366 | NLP + regex + checksum | ~215 MB + model | 76 from 18 countries (6 on by default for English) | Yes (default) |

Country-specific IDs exclude emails, phone numbers, IP addresses, credit cards and
secrets; most of these libraries detect some of those too. Presidio reaches further
outside Europe (India, Korea and South Africa, for example). In the EU, piigex covers
24 member states and Presidio covers six.

piigex's 8 MB is 2.4 MB for piigex itself and 5.6 MB for `python-stdnum` 2.2.
scrubadub 2.x pulls in scipy, numpy, scikit-learn, phonenumbers, faker, nltk, regex
and dateparser, and that ML and data stack accounts for most of its size.

Throughput: the default `Scrubber().clean` ran at a median of 3.5 MB/s on a 10 MB mixed
corpus, and 1.8 MB/s with every detector on (127 then). These are the medians of three runs
of the benchmark, measured on a slow Windows 11 virtual machine. Run
`python scripts/bench.py` to get a figure for your machine;
[docs/benchmarks.md](docs/benchmarks.md) has the details. The other libraries were not
benchmarked here.

---

## API reference

```python
from piigex import Scrubber, clean, scan, Match

# Module-level convenience (uses the default Scrubber: the 93 default-on detectors)
scan(text: str) -> list[Match]
clean(text: str) -> str

# Configurable scrubber
s = Scrubber(
    detectors=None,            # None = default set; or ["es_dni", "intl_iban"]
    exclude=None,              # detector names to exclude from the default set
    regions=None,              # ["es", "intl"]: None = all regions
    prefer=None,               # ["us", "gb"]: break same-length label ties
    min_feasibility="medium",  # "high" | "medium" | "low"
    validate=True,             # False = shape-only, skip checksum
    stable_tokens=False,       # True -> same value -> same numbered token per call
    token_format="{{{name}}}", # produces {{TOKEN}} by default
    token_map=None,            # a persistent TokenMap shares state across calls;
                               # needs stable_tokens=True or a Hash strategy
    strategy="token",          # "mask", Mask(...), Hash(key=...) or a callable
)

# Match fields (frozen dataclass)
Match(name, token, start, end, value, valid, path)
#     str   str    int   int  str   bool   str   # path populated by scan_json only
```

### Validation behaviour

`validate=True` (default): regex locates, checksum confirms. Matches with invalid checksums
are returned with `valid=False`, where they overlap no valid match, and are **not**
replaced by `clean()`.

`validate=False`: shape-match only. This is useful for catching likely PII even when
the value is truncated or encoded.

Matching tolerates common ways of typing a value. No-break and other Unicode spaces count as
spaces, full-width and Arabic-Indic digits as ASCII digits, and zero-width characters
are skipped, while offsets and `Match.value` stay those of the original text. IBANs
also match in lowercase or with `-` and `.` groups, DNIs as `12.345.678-Z` or
`12345678-Z`, and emails with accented or non-Latin letters or `%40`. See
[docs/api.md](docs/api.md#folded-characters-and-separators) for the full list.

### Stable tokens

```python
s = Scrubber(stable_tokens=True)
s.clean("NIE X1234567L appears again as X1234567L")
# -> "NIE {{ES_NIE_1}} appears again as {{ES_NIE_1}}"
```

Normalized equivalents (e.g. spaced vs. compact IBAN) map to the same token index.
The counter resets each `clean()` call unless you pass a persistent `TokenMap`:

```python
from piigex import TokenMap
tm = TokenMap()
s.clean(doc1, token_map=tm)
s.clean(doc2, token_map=tm)  # same values -> same indices across both docs
```

`tm.to_map()` returns the tokens and their original values, and `restore` puts the
values back into any text that quotes the tokens. On the command line,
`piigex scrub --map FILE` writes the same map.

---

## When NOT to use this library

piigex only detects structured identifiers: tax codes, account numbers, social security
numbers, and other formats that have a defined shape and a checksum algorithm.

It will not detect:
- Names, organizations, or postal addresses outside the transcript redactor (no NER)
- Dates of birth written in natural language
- Free-form sensitive content

If you need any of that, look at [Microsoft Presidio](https://microsoft.github.io/presidio/)
or a spaCy-based NER pipeline. Those tools require ML models. piigex deliberately does not.

---

## Documentation

- [docs/index.md](docs/index.md): landing page and design overview
- [docs/coverage.md](docs/coverage.md): every detector grouped by region
- [docs/api.md](docs/api.md): Python API reference
- [docs/cli.md](docs/cli.md): command-line usage
- [docs/transcript.md](docs/transcript.md): redacting AI chat transcripts
- [docs/extending.md](docs/extending.md): how to add a new detector
- [docs/benchmarks.md](docs/benchmarks.md): how to measure throughput, with measured numbers
- [docs/stability.md](docs/stability.md): what stays the same across 1.x releases, and the
  supported Python versions

---

## Scope

Structured identifiers, plus names found from anchors in transcripts. No NER, no ML. The
only runtime dependency is `python-stdnum`.
