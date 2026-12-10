# piigex

A small PII detection and redaction library for structured identifiers. It uses regex
plus checksum validation. There is no ML model, no NLP pipeline, and no large dependency tree.

Use it to sanitize chatbot input before it hits an LLM, scrub logs, or redact customer
support transcripts. It covers identifiers from 42 countries: 24 EU member states, the United
Kingdom, Iceland, Norway, Switzerland, the United States, Canada, Australia, New Zealand,
Argentina, Brazil, Chile, Mexico, China, India, Israel, South Korea, Turkey and South Africa.
Two more regions hold international identifiers (IBAN, BIC, credit cards, email, IP and MAC
addresses) and API keys and other secrets, for 44 regions in total.

---

## Redacting AI transcripts

The main use case: share a Claude Code, Codex, ChatGPT or Claude.ai transcript without
sharing who you are. `piigex transcript` runs on your machine and keeps roles and
structure intact. The same person gets the same `{{PERSON_n}}` token in every turn, OS
accounts and host names in paths and prompts become `{{USER_n}}` and `{{HOST_n}}`, and
IDs and pasted API keys get numbered tokens. A local map lets you put the values back
into an AI reply.

```sh
piigex transcript session.jsonl -o shared.jsonl --map session.map.json
piigex restore reply.txt --map session.map.json
```

Names are found from anchors such as "my name is", greetings, speaker labels, git
author lines and `--name`, not by a language model. See
[docs/transcript.md](docs/transcript.md) for what is and is not redacted.

---

## Quickstart

```python
from piigex import clean, scan

clean("Send payment to ES91 2100 0418 4502 0005 1332 by Friday")
# → "Send payment to {{IBAN}} by Friday"

scan("IBAN: DE89370400440532013000")
# → [Match(name='intl_iban', token='IBAN', start=6, end=28,
#          value='DE89370400440532013000', valid=True)]

# Fine-grained control
from piigex import Scrubber
s = Scrubber(regions=["es", "intl"], stable_tokens=True)
s.clean("DNI 12345678Z and card 4111 1111 1111 1111")
# → "DNI {{ES_DNI_1}} and card {{CREDIT_CARD_1}}"
```

---

## JSON / dict payloads

`clean_json` and `scan_json` walk nested dicts, lists, and tuples. They only touch
string values; keys, numbers, booleans, and the overall structure are left untouched.
`scan_json` returns each `Match` with a dotted `path` showing where the PII was found.

```python
import piigex

payload = {
    "user": {"email": "alice@example.com", "iban": "GB29NWBK60161331926819"},
    "amount": 100,
}

piigex.clean_json(payload)
# → {"user": {"email": "{{EMAIL}}", "iban": "{{IBAN}}"}, "amount": 100}

for m in piigex.scan_json(payload):
    print(f"{m.path}: {m.name}")
# user.email: intl_email
# user.iban:  intl_iban
```

The CLI exposes the same behaviour with `--json`:

```sh
cat payload.json | piigex scrub --json
cat payload.json | piigex scan  --json    # match list with "path" field
```

---

## Coverage

127 detectors across 44 regions. 93 are on by default. The other 34
(phone numbers, low-risk shape-only IDs, bare digit IDs with a weak check digit
and secrets) are off, since they produce more false positives. Turn them on by name
with `detectors=[...]`.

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
| intl | `intl_iban`, `intl_eu_vat`, `intl_bic`, `intl_credit_card`, `intl_email`, `intl_ipv4`, `intl_ipv6`, `intl_mac` |

Countries with VAT coverage only (via `intl_eu_vat`): CY, LU, MT.

Opt-in detectors (default disabled, `feasibility="medium"`):
- Phone: `intl_phone_e164`, `es_phone`, `it_phone`, `fr_phone`, `de_phone`, `pt_phone`, `nl_phone`, `be_phone`, `us_phone`
- Shape-only IDs: `es_passport`, `es_matricula`, `fr_cni`, `pt_passport`, `nl_passport`, `be_ogm_vcs_delimited`, `us_passport`
- Canada: `ca_bn`, `ca_bc_phn`
- Bare digit IDs with a weak check digit: `au_tfn`, `au_acn`, `no_orgnr`, `il_idnr`
- Secrets (`feasibility="high"`): `secrets_aws_access_key`, `secrets_github_token`,
  `secrets_gitlab_token`, `secrets_slack_token`, `secrets_stripe_key`,
  `secrets_anthropic_key`, `secrets_openai_key`, `secrets_google_api_key`, `secrets_jwt`,
  `secrets_private_key`, `secrets_url_credentials`, `secrets_assignment`. These catch API
  keys, tokens, PEM and PGP private keys, passwords in URLs and assignments whose key
  names a credential (`KEY=value`, `KEY: value`, `"key": "value"`, `'key' => 'value'`).
  `secrets_url_credentials` replaces only `user:password`, and `secrets_assignment`
  replaces only the value, so `DB_PASSWORD=hunter22` becomes
  `DB_PASSWORD={{SECRETS_ASSIGNMENT}}`. With `secrets_assignment` on, `clean_json` and
  `scan_json` also treat a whole value under a credential-named dict key as a secret,
  so `{"password": "hunter 22"}` becomes `{"password": "{{SECRETS_ASSIGNMENT}}"}`. The
  full list is in `piigex.presets.SECRET_DETECTORS`:
  `Scrubber(detectors=list(SECRET_DETECTORS))`.

Enable them by name: `Scrubber(detectors=["us_phone", "us_passport", ...])`. They
stay off by default because phone numbers and shape-only IDs are noisier, and a
bare 8- or 9-digit number with a mod-10 or mod-11 check passes by chance far too
often: about 45% of valid TFNs and ACNs also pass `us_ssn`, and every valid
compact Israeli ID number is also a valid `fr_siren`. The
`regions` and `min_feasibility` parameters only narrow the default set, so they
cannot enable a `default_enabled=False` detector on their own.

The internals are country-agnostic, so adding a new region means dropping detector
modules under `src/piigex/detectors/<iso2>/`.

---

## Comparison

Install sizes measured with `du -sh` against a clean venv (baseline pip/setuptools
excluded), Python 3.13. Presidio spaCy model (`en_core_web_lg`, downloaded separately)
adds a further 560 MB.

| Library | Approach | Net install size | Structured IDs | Requires ML |
|---------|----------|------------------|----------------|-------------|
| **piigex** | regex + checksum | **~6 MB** | 127 (93 default + 34 opt-in) | No |
| commonregex | regex only | ~6 KB | None | No |
| piiregex | regex only | ~4 KB | None | No |
| scrubadub | regex + optional NLP | ~335 MB | Limited (IBAN only) | Optional |
| Microsoft Presidio | NLP + ML | ~200 MB + model | Via custom recognizers | Yes (default) |

Size breakdown for piigex: `python-stdnum` is 5.7 MB and the piigex source itself is
about 150 KB. scrubadub 2.x pulls in scipy, numpy, scikit-learn, phonenumbers, faker,
nltk, regex, and dateparser as transitive dependencies. Most of its install weight is
that ML/data stack, not the detection code.

---

## API reference

```python
from piigex import Scrubber, clean, scan, Match

# Module-level convenience (uses the default Scrubber: all high/medium detectors)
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
    stable_tokens=False,       # True → same value → same numbered token per call
    token_format="{{{name}}}", # produces {{TOKEN}} by default
    token_map=None,            # pass a persistent TokenMap to share state across calls
    strategy="token",          # "mask", Mask(...), Hash(key=...) or a callable
)

# Match fields (frozen dataclass)
Match(name, token, start, end, value, valid, path)
#     str   str    int   int  str   bool   str   # path populated by scan_json only
```

### Validation behaviour

`validate=True` (default): regex locates, checksum confirms. Matches with invalid checksums
are returned with `valid=False` and are **not** replaced by `clean()`.

`validate=False`: shape-match only. This is useful for catching likely PII even when
the value is truncated or encoded.

### Stable tokens

```python
s = Scrubber(stable_tokens=True)
s.clean("NIE X1234567L appears again as X1234567L")
# → "NIE {{ES_NIE_1}} appears again as {{ES_NIE_1}}"
```

Normalized equivalents (e.g. spaced vs. compact IBAN) map to the same token index.
The counter resets each `clean()` call unless you pass a persistent `TokenMap`:

```python
from piigex import TokenMap
tm = TokenMap()
s.clean(doc1, token_map=tm)
s.clean(doc2, token_map=tm)  # same values → same indices across both docs
```

`tm.to_map()` returns the tokens and their original values, and `restore` puts the
values back into any text that quotes the tokens. On the command line,
`piigex scrub --map FILE` writes the same map.

### Masks and pseudonyms

```python
from piigex.strategies import Hash, Mask

Scrubber(strategy="mask").clean("card 4111 1111 1111 1111")
# → "card **** **** **** 1111"
Scrubber(strategy=Hash(key=key)).clean("DNI 12345678Z")
# → "DNI {{ES_DNI_3fa9c0d1e2b4}}": the same digest for the same key and value
```

A mask keeps the last characters visible, so it is not anonymisation. A keyed hash is a
pseudonym: anyone with the key can recover a value by trying candidates, so keep the
key secret. Secrets are always masked as a fixed run of 8 characters. See
[docs/api.md](docs/api.md#strategies).

---

## When NOT to use this library

piigex only detects structured identifiers: tax codes, account numbers, social security
numbers, and other formats that have a defined shape and a checksum algorithm.

It will not detect:
- Names, organizations, or postal addresses (no NER)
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

---

## Scope

Structured identifiers only. No NER, no ML. EU, UK, and US country coverage. The only
runtime dependency is `python-stdnum`.
