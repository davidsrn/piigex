# Python API

All public names are re-exported from the top-level `piigex` package.

```python
from piigex import Scrubber, clean, scan, clean_json, scan_json, Match
```

The package includes a `py.typed` marker, so all signatures below are visible
to `mypy --strict` consumers with no extra configuration.

## Module-level convenience

For one-shot redaction with the default detector set:

```python
piigex.scan(text: str) -> list[Match]
piigex.clean(text: str) -> str
piigex.scan_json(obj: Any) -> list[Match]
piigex.clean_json(obj: Any) -> Any
```

These use a shared `Scrubber()` that is initialised lazily. The construction is
thread-safe: the first call takes the lock, and every other call hits the
cached instance.

## `Scrubber`

```python
Scrubber(
    detectors: list[str] | None = None,
    *,
    exclude: list[str] | None = None,
    regions: list[str] | None = None,
    min_feasibility: str = "medium",
    validate: bool = True,
    stable_tokens: bool = False,
    token_format: str = "{{{name}}}",
    token_map: TokenMap | None = None,
    prefer: list[str] | None = None,
)
```

### Filtering which detectors run

| Parameter | Behaviour |
|---|---|
| `detectors=None` (default) | use the default set (every detector with `default_enabled=True`, further filtered by `regions` and `min_feasibility`) |
| `detectors=["es_dni", "intl_iban"]` | use only these detectors, regardless of their `default_enabled` flag |
| `exclude=["intl_email", "intl_ipv4"]` | remove names from whichever set is selected |
| `regions=["es", "intl"]` | restrict the default set to these ISO-2 region codes (no effect when `detectors=` is explicit) |
| `min_feasibility="high"` | drop any default detector with feasibility weaker than `high` (no effect when `detectors=` is explicit) |

### Label collisions

Some identifiers share a shape and a checksum. A 10-digit US NPI such as
`1234567893` also passes the Bulgarian `bg_pnf` check, and the RTN
`011000015` also passes the French `fr_siren` check. The value is redacted
either way. Only the token label can be wrong.

When two valid candidates cover the same span, the engine first looks for a
context keyword written before the value. Detectors list these keywords in
their `context` ClassVar: `us_npi` has `npi` and `national provider`, `bg_pnf`
has `pnf` and `лнч`. A keyword counts when it ends within 48 characters before
the value, on the same line. Case does not matter, and a space in a keyword
also matches `-`, `_` or `.`, so `T.C. Kimlik No` finds the `tr_tckimlik`
keyword `t c kimlik`. A keyword must not be glued to a letter or digit before
it or to a letter after it. A digit may follow it, so `PNF1234567893` counts.
When several tied detectors have a keyword in range, the one with the nearest
keyword wins.

```python
Scrubber().scan("NPI: 1234567893")[0].name         # "us_npi"
Scrubber().scan("PNF 1234567893")[0].name          # "bg_pnf"
Scrubber().scan("routing 011000015")[0].name       # "us_rtn"
Scrubber().scan("NPI 1234567893, PNF 1234567893")  # us_npi, then bg_pnf
```

Keywords change the label only. They never make an invalid value valid, never
widen or shrink a span, and never hand the match to a detector that did not
match the same span. Keywords written after the value are not used. Text is
matched as written, so a keyword typed with a combining accent (NFD) does not
match a keyword stored with the composed letter.

With no keyword in range, the engine picks the detector whose name sorts
first. That is why a default `Scrubber()` labels a bare `1234567893` as
`bg_pnf`. There are two ways to change that:

- `regions=["us"]` drops the other regions from the active set, so they never
  compete.
- `prefer=["us"]` keeps every detector active and only changes who wins a tie.

`prefer` takes region codes and detector names, in priority order. A detector
ranks at the first entry that equals its name or its region. Lower ranks win,
and equal ranks fall back to alphabetical order. Unknown entries are ignored.

```python
Scrubber(prefer=["us"]).scan("1234567893")[0].name            # "us_npi"
Scrubber(prefer=["bg_pnf", "us"]).scan("1234567893")[0].name  # "bg_pnf"
```

`prefer` never enables or disables a detector, and it never lets a shorter
match beat a longer one. It applies after the validity filter, so with
`validate=True` a valid candidate still beats an invalid one. `prefer=None`
and `prefer=[]` behave the same as leaving it out.

A context keyword outranks `prefer`. The keyword is evidence about one
occurrence, while `prefer` is a default for the whole text, so
`Scrubber(prefer=["us"])` still labels `PESEL 96481834803` as `pl_pesel`.
Without a keyword in range, `prefer` decides as before. Two tied detectors
whose keywords sit at the same distance also fall back to `prefer`, then to
alphabetical order.

[docs/collisions.md](collisions.md) lists the default detectors that accept
the same test samples. Each of them has context keywords.

### Validation

- `validate=True` (default): the regex finds candidates, the validator confirms
  the checksum, and `clean()` only redacts when both pass. A candidate that fails
  its checksum never hides a valid one: the scanner tries again from the next
  character, so `1234 5678 9012 3456 4111111111111111` still finds the card.
  Invalid matches are returned with `valid=False` where they overlap no valid
  match, so callers can inspect them.
- `validate=False`: every candidate is treated as valid for redaction purposes
  by `clean()`. `Match.valid` still reflects the real checksum result, so
  callers can tell shape-only matches apart from checksum-valid ones.

### Tokens

`token_format` controls the placeholder string. The token name is substituted
for `{name}`:

```python
Scrubber(token_format="{{{name}}}")  # default -> {{ES_DNI}}, {{IBAN}}
Scrubber(token_format="[{name}]")    # -> [ES_DNI], [IBAN]
Scrubber(token_format="<<{name}>>")  # -> <<ES_DNI>>, <<IBAN>>
```

With `stable_tokens=True`, repeated occurrences of the same normalised value
share the same numeric suffix within one `clean()` call:

```python
s = Scrubber(stable_tokens=True)
s.clean("NIE X1234567L appears again as X1234567L")
# -> "NIE {{ES_NIE_1}} appears again as {{ES_NIE_1}}"
```

Normalisation strips separators (spaces, dots, dashes) and lowercases the
value, so the spaced and compact IBAN forms share a token index:

```python
s.clean("Compare ES91 2100 0418 4502 0005 1332 with ES9121000418450200051332")
# -> "Compare {{IBAN_1}} with {{IBAN_1}}"
```

For state that persists across `clean()` calls, pass a `TokenMap`:

```python
from piigex import TokenMap

tm = TokenMap()
s = Scrubber(stable_tokens=True, token_map=tm)
s.clean(doc1)  # values get tokens 1, 2, 3...
s.clean(doc2)  # same values across docs reuse those indices
```

## `Match`

```python
@dataclass(frozen=True)
class Match:
    name: str    # detector name, e.g. "es_dni"
    token: str   # placeholder token, e.g. "ES_DNI"
    start: int   # offset in the input string
    end: int
    value: str   # the matched substring
    valid: bool  # checksum result (always populated)
    path: str    # JSON path, populated by scan_json only
```

## `Scrubber.scan` / `Scrubber.clean`

```python
Scrubber.scan(text: str) -> list[Match]
Scrubber.clean(text: str, *, token_map: TokenMap | None = None) -> str
```

`scan()` returns matches in left-to-right order without overlap. With
`validate=True`, an invalid candidate is left out when it overlaps a valid match
or an earlier invalid one. `clean()` only redacts the validated ones, unless the scrubber
was created with `validate=False`.

The per-call `token_map=` on `clean()` overrides the scrubber's persistent
token map for that call only. Use it when you want a stable-token document
boundary without rebuilding the scrubber.

## `Scrubber.scan_json` / `Scrubber.clean_json`

```python
Scrubber.scan_json(obj: Any) -> list[Match]
Scrubber.clean_json(obj: Any) -> Any
```

Both walk nested dicts, lists, and tuples. They only touch string values.
Keys, numbers, booleans, `None`, and the surrounding structure are preserved.
Unknown types pass through unchanged.

`scan_json` populates `Match.path` with a dotted path showing where the PII
was found:

```python
payload = {"user": {"email": "alice@example.com"}, "amounts": [100, 200]}
for m in piigex.scan_json(payload):
    print(m.path, m.name)
# user.email intl_email
```

Keys that contain `.`, `[`, or `]` are bracket-quoted in the path
(`segment["weird.key"]`) so the segments stay unambiguous.

When `secrets_assignment` is enabled, a value whose dict key names a
credential (`password`, `DB_PASS`, `apiKey`, `client_secret`, `pin` and so on)
is treated as a secret as a whole. `clean_json` replaces a string with
`{{SECRETS_ASSIGNMENT}}` and `scan_json` reports one match covering it. Only
pure placeholders are left alone and scanned as usual: `${...}`, `{{...}}`,
`<...>`, `%(...)s`, `$VAR`, empty strings, `***` or `xxx` masks and words such
as `changeme`. Lists and tuples under such a key are handled element by
element. An integer with 4 or more digits is replaced too, and since the
token is a string, `{"pin": 1234}` becomes `{"pin": "{{SECRETS_ASSIGNMENT}}"}`.

## Secrets preset

The `secrets` region (API keys, tokens, private keys, credentials in URLs and
assignments) is off by default. `piigex.presets.SECRET_DETECTORS` is a tuple
of every secrets detector name and is the supported way to turn the region on:

```python
from piigex import Scrubber
from piigex.presets import SECRET_DETECTORS

s = Scrubber(detectors=list(SECRET_DETECTORS))
```

`piigex.presets.is_secret_key(name)` returns whether a key name counts as a
credential. It is the same rule `secrets_assignment` applies to keys in text
and to dict keys in `clean_json`.

### Known limits of `secrets_assignment`

- Values must be 4 to 4096 characters. A longer value is not matched at all.
- The key text before and after the keyword is capped at 128 characters each.
- A quoted value stays on one line. When the closing quote is missing, the
  value runs to the end of the line.
- An unquoted value ends at whitespace or a quote, so `password=correct horse`
  redacts only `correct`.
- Short keywords (`pass`, `pwd`, `auth`, `pin`, access and private keys) count only
  at the start of a key word, so `DB_PASS` and `redisPass` match but `bypass` does
  not. Long keywords (password, passwd, secret, token, api key, credentials) also match
  when glued to letters in front, as in `PGPASSWORD` or `clientsecret`.
- Keys whose last word is a setting such as `timeout`, `port`, `count`, `type` or
  `endpoint` are not credentials (`auth_timeout`, `token_endpoint`).

## `TokenMap`

```python
from piigex import TokenMap

tm = TokenMap()
tm.get("intl_iban", "es9121000418450200051332")  # -> 1 (first time)
tm.get("intl_iban", "es9121000418450200051332")  # -> 1 (same input)
tm.get("intl_iban", "de89370400440532013000")    # -> 2 (new input)
tm.reset()  # counters and seen-set cleared
```

## `TranscriptRedactor` and `restore`

```python
from piigex import TranscriptRedactor, restore

r = TranscriptRedactor(
    names=["Marta Núñez"], self_identity=False, redact_remotes=False,
    detectors=None, exclude=None, regions=None, prefer=None, secrets=True,
)
result = r.redact_file("session.jsonl")  # or redact_text(s), redact_bytes(b), redact_json(obj)
result.text        # redacted output in the input's format
result.token_map   # the map file content as a dict
result.report      # counts, audit failures and warnings, notes
result.data        # redact_json only: the redacted Python object
result.encoding    # redact_file and redact_bytes: the input encoding, for writing back
result.map_json()  # the map serialized as the CLI writes it
result.to_bytes()  # the output encoded like the input (cp1252, UTF-16, stray bytes kept)

text = restore("Thanks {{PERSON_1}}", result.token_map)
text.restored, text.unknown  # how many tokens were replaced and left alone
```

`restore` returns a `str` subclass with two counters. The API never raises on audit
failures; check `result.report["audit"]["failures"]`. See [transcript.md](transcript.md)
for what is redacted, the map format and the audit.

## Registry helpers

```python
from piigex.detectors import get_registry, get_detectors

registry = get_registry()              # dict[str, Detector] of all loaded detectors
default_set = get_detectors()          # the same filtering Scrubber() would apply
es_only = get_detectors(regions=["es"])
```

`get_detectors` accepts the same `names`, `regions`, `min_feasibility`, and
`exclude` arguments as `Scrubber.__init__`.

## Conflict resolution

When the scan engine finds candidates from multiple detectors at the same text
position, it selects one match using these rules in order:

1. **Longest match wins.** The candidate with the highest end offset is chosen.
   This is the common case; most detector shapes do not overlap.

2. **Nearest context keyword.** Among candidates that end at the same
   position, the one whose keyword ends nearest before the match wins, counting
   keywords within 48 characters on the same line. See
   [Label collisions](#label-collisions).

3. **`prefer` rank**, when `prefer` is set.

4. **Alphabetical tie-break.** The candidate whose `name` sorts earliest
   alphabetically wins. Detectors are registered in sorted directory order, so
   this tie-break is deterministic and reproducible across runs.

When `validate=True` (the default), invalid candidates are filtered out before
any rule is applied. A valid shorter match therefore beats an invalid longer
one. When every candidate at a position is invalid, the same rules pick the
label of the invalid match that `scan()` reports. With `validate=False` the
rules apply to every candidate.

On 9- and 10-digit Luhn-valid values with no keyword nearby, cross-region
collisions can occur: the value is always redacted, but the token label reflects
whichever detector comes first alphabetically. Known collisions are listed in
[docs/collisions.md](collisions.md). Using `Scrubber(detectors=[...])` to enable
only the detectors you need removes the ambiguity entirely.

## Token naming

Token strings follow two conventions:

| Category | Convention | Examples |
|---|---|---|
| Regional detectors | `{CC}_{CODE}` — ISO 3166-1 alpha-2 country code, underscore, mnemonic in SCREAMING\_SNAKE\_CASE | `ES_DNI`, `US_SSN`, `GB_NINO`, `FR_SIREN` |
| International detectors | Unprefixed mnemonic | `IBAN`, `EMAIL`, `MAC`, `BIC`, `CREDIT_CARD`, `EU_VAT`, `IPV4`, `IPV6` |

The one exception is `INTL_PHONE_E164`, which carries an explicit `INTL_` prefix
to avoid a `PHONE` collision with the eight regional phone detectors
(`BE_PHONE`, `DE_PHONE`, `ES_PHONE`, `FR_PHONE`, `IT_PHONE`, `PT_PHONE`,
`NL_PHONE`, `US_PHONE`). All other international tokens are unambiguous without
a prefix.

The raw token string (e.g. `US_SSN`) is stored in `Match.token`. The formatted
placeholder (e.g. `{{US_SSN}}`) is produced by the `token_format` at render
time and can be changed without touching detector code.
