# Python API

The public names below are re-exported from the top-level `piigex` package. The
`Mask` and `Hash` strategies live in `piigex.strategies`, and the secrets preset in
`piigex.presets`.

```python
from piigex import Scrubber, clean, scan, clean_json, scan_json, Match
from piigex import TokenMap, restore, TranscriptRedactor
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
    strategy: str | Mask | Hash | Callable[[Match], str] = "token",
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

`detectors` and `exclude` take detector names, `regions` takes region codes, and
`prefer` takes either. Opt-in detectors count as known names, and their regions
(such as `il` and `secrets`) as known codes. Any other entry makes the
constructor raise `ValueError` naming each unknown entry, quoted, so a typo such
as `detectors=["es_dnii"]` cannot leave text in clear. Entries are
case-insensitive. `exclude` may name a detector that is not active. A single
string counts as one entry: `regions="es,intl"` is the unknown code `'es,intl'`,
so pass a list. An entry that is not a string raises `TypeError`, as does a
`min_feasibility` that is not a string. An unknown `min_feasibility` raises
`ValueError`. Each option is read once, so a generator
works.

A region whose detectors are all opt-in adds nothing to the default set. Naming
one in `regions` therefore raises a `ValueError` (the `SelectionError` subclass from
`piigex.detectors`; catch `ValueError`), and the message lists its detectors so you can
name them in `detectors=[...]`:

```python
Scrubber(regions=["es", "il"])
# SelectionError: region(s) with only opt-in detectors: 'il' (il_idnr); name them with detectors=[...]
Scrubber(detectors=["il_idnr"])  # fine
```

When `regions` or a non-empty `detectors` is given and nothing is left to run,
the constructor raises `ValueError("no detectors selected")`, for example with
`regions=[]` or with `detectors=["es_dni"], exclude=["es_dni"]`. An explicit
`detectors=[]` stays valid and finds nothing. With neither option given, an
empty set is allowed.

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
and equal ranks fall back to alphabetical order. Entries are case-insensitive.
An entry that is neither a region code nor a detector name raises `ValueError`.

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
`Scrubber(prefer=["hr"])` still labels `PESEL 96481834803` as `pl_pesel`, while the
bare `96481834803` is `hr_oib`.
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

### Folded characters and separators

Detectors match on a folded copy of the text. Every Unicode space (no-break,
narrow no-break, thin, ideographic) counts as a space, line and paragraph
separators count as a line break, Unicode hyphens and the minus sign count as `-`,
full-width ASCII counts as ASCII, and decimal digits of any script (Arabic-Indic,
Devanagari, Thai, full-width) count as ASCII digits. Zero-width spaces, soft hyphens,
direction marks and the BOM are ignored. Folding changes matching only:
`Match.start` and `Match.end` are offsets in the original text, `Match.value` is
always `text[start:end]` with the folded characters as written, and the text around
a match comes back byte for byte.

```python
from piigex import clean, scan

clean("IBAN ES91\xa02100\xa00418\xa04502\xa00005\xa01332 ok")
# -> "IBAN {{IBAN}} ok"
text = "card ٤١١١١١١١١١١١١١١١"  # Arabic-Indic digits
[m] = scan(text)
m.start, m.end, m.value == text[5:]
# -> (5, 21, True)
```

When the text holds a character that folds, the engine also runs the same detectors
on the original text, so folding never redacts less than matching without it. A
zero-width space can join two numbers into one that no detector accepts
(`4111111111111111`, U+200B, `1234`); the card is still found on the original text. Where a
folded match covers only part of such a match, the rest is reported as a fragment
with its own label, and a mask hides the fragment as a fixed run of 8 characters.
Characters outside the Basic Multilingual Plane, such as mathematical digits, are not
folded.

A few detectors also accept more separators, each with the same checksum:

- `intl_iban`: lowercase, groups split by spaces, `-` or `.` (one kind per value),
  and one line break between two space-separated groups. When a spaced IBAN is
  followed by a short word or number that the pattern reads as one more group
  (`... 1332 AND more`, `... 1332 2024`), the match is cut back to the longest form
  that passes the checksum. Mixed case (`Es91`) and mixed separators are not
  accepted.
- `es_dni`: `12345678-Z`, `12.345.678-Z`, `12345678 Z` and `12345678z`. A lowercase
  letter after a space is not accepted, because Spanish `y`, `a`, `o` and `e` are
  words. `es_nie`: a `-` after the first letter and a `-` or space before the check
  letter, and an all-lowercase form.
- `intl_credit_card`: groups split by dots, or one line break in place of one space (not in
  19-digit numbers). When a card ends inside another value that starts at one of its groups,
  both are redacted. If the card is broken over a line and every line is a value, as in a
  list of Aadhaar numbers, each line gets its own label. Otherwise the card keeps its own
  token, and the rest of the other value gets a second one:
  `5893 8435 3409 7268-john@example.com` becomes `{{CREDIT_CARD}}-{{EMAIL}}`. A mask hides
  that rest as 8 `char`.
- `intl_email`: Latin letters with accents in the local part and the domain, in
  composed or decomposed form, `%40` for `@`, and punycode TLDs such as `xn--p1ai`.
  Addresses in other scripts (`иван@пример.рф`, `user@例え.jp`) match too. Prose written
  without spaces may touch such an address, and up to 64 characters of it can be redacted
  with the address.

Stable tokens and hash digests use the folded value, so the ASCII and Arabic-Indic
spellings of one card number, or the composed and decomposed spellings of one email,
share a token. The map keeps the first raw spelling it sees. When one text holds
two spellings of a value, `restore` puts back the first spelling for both, so the
restored text can differ from the input there.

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

### Strategies

`strategy` decides what replaces a match in `clean()` and `clean_json()`. `scan()` and
`scan_json()` ignore it.

```python
from piigex.strategies import Hash, Mask

Scrubber(strategy="token")                   # default: {{ES_DNI}}, as above
Scrubber(strategy="mask")                    # Mask() with its defaults
Scrubber(strategy=Mask(keep=2, char="#"))
Scrubber(strategy=Hash(key=b"16 or more bytes"))
Scrubber(strategy=lambda m: f"<{m.name}>")   # any callable taking a Match
```

`Mask` and `Hash` are frozen dataclasses in `piigex.strategies`; they are not exported
from `piigex`. A wrong strategy fails in `Scrubber(...)`, not in `clean()`: `"hash"`
and unknown strings raise `ValueError` (a hash needs a key), and the classes
themselves (`strategy=Mask`) or a value that is not callable raise `TypeError`.

**Mask** (`Mask(keep=4, char="*")`) replaces each letter and digit of the value with
`char`, except the last `keep` of them. Spaces and punctuation stay where they are:

```python
s = Scrubber(strategy="mask")
s.clean("card 4111 1111 1111 1111")  # -> "card **** **** **** 1111"
s.clean("mail marta.nunez@example.com")  # -> "mail *****.*****@******e.com"
```

A value with `keep` or fewer letters and digits is masked whole, so a short value is
never shown in full, and `keep=0` masks everything. Values from the `secrets`
detectors, from `value_group` detectors (fragments included), keyed JSON secrets and
any match that overlaps a credential value always become exactly 8 `char`, so neither
their tail nor their length shows. `char` must be one character that is not a letter,
a digit, `{` or `}`, and `keep` must be 0 or more; otherwise `ValueError`.
`token_format` and `stable_tokens` do not apply to masks.

A mask cannot be undone, and it is not anonymisation: the visible tail is real data.

**Hash** (`Hash(key, length=12)`) gives a pseudonym that stays the same across calls,
files and runs, so two exports redacted with the same key can still be joined on the
redacted column:

```python
s = Scrubber(strategy=Hash(key=b"sixteen byte key"))  # key: bytes, at least 16 of them
s.clean("DNI 12345678Z")  # -> "DNI {{ES_DNI_f0369c07c964}}" (digest depends on the key)
```

The digest is the first `length` hex characters of HMAC-SHA256 over a canonical form
of the matched text, encoded as UTF-8 and rendered through `token_format`. For
structured identifiers the text is NFKC-normalised and casefolded and only its letters
and digits are kept, so separator and case variants share a pseudonym (`12.345.678-Z`
and `12345678z`, or a spaced and a compact IBAN). Emails and IP addresses are
normalised and casefolded but keep their separators, so `ab@cd.example.com` and
`abc@d.example.com` stay apart, and secrets are hashed exactly as written, since they
are case-sensitive. The form depends on the kind of detector, and detectors that can
match the same value use the same form, so the digest stays the same when a value gets
another label (through `prefer`, a context keyword or a new detector); only the prefix
changes. As a result, two tokens with different labels and the same digest hold the
same value. One case keeps the form of the winner: a secret assignment value that is
also a valid structured ID on the same span (`password=<IBAN>`) is hashed as the ID by
default and exactly when `prefer` ranks `secrets_assignment` (or `secrets`) above the ID, so that `prefer`
setting changes its digest. A detector's `normalize()` plays no part, so changing it does not change
pseudonyms. A digest stays the same across 1.x for the same key, `length`, matched text
and digest form on the same Python minor version. For text outside ASCII it can differ
between Python versions, because Unicode normalisation follows the Unicode data of the
Python that runs it. A release that changes a match span, a digest form or the fold
table says so under Changed. See [stability.md](stability.md).

`key` must be `bytes` (a `str` or `bytearray` raises `TypeError`) of at least 16 bytes,
and `length` must be 12 to 64. `repr(Hash(...))` leaves the key out, no error message
contains it, and it is never written to a map. Pickling a `Hash`, or a `Scrubber` that
uses one, does store the key in the pickle, so treat such a pickle like the key itself.
`stable_tokens` is ignored, since the digest is stable already.

This is pseudonymisation, not anonymisation. Many identifiers have small value spaces
(an 8-digit DNI has 10^8 values), so anyone who has the key can find a value by trying
every candidate. Keep the key secret.

**Callable**: any other callable gets the `Match` and returns the text to insert, as
is. A return value that is not a `str` raises `TypeError`, and an exception from the
callable propagates. A `value_group` detector can report fragments of one value; each
fragment is its own `Match`.

`TranscriptRedactor` has no strategy: its person, account and host tokens and its audit
need the token shapes.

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

Which `TokenMap` a call records into:

- Token strategy with `stable_tokens=True`: the `token_map` argument, else the
  scrubber's own `token_map`, else a new one for this call.
- Hash strategy: the `token_map` argument or the scrubber's own one, when there is
  one. Otherwise nothing is recorded.
- Token strategy with `stable_tokens=False`: a `token_map` argument raises
  `ValueError("token_map needs stable_tokens=True")`, and so does
  `Scrubber(token_map=tm)`. Without the counter there is nothing to record.
- Mask and callable strategies: a `token_map` argument, or `Scrubber(token_map=...)`,
  raises `ValueError`.

## `Scrubber.scan_json` / `Scrubber.clean_json`

```python
Scrubber.scan_json(obj: Any) -> list[Match]
Scrubber.clean_json(obj: Any, *, token_map: TokenMap | None = None) -> Any
```

Both walk nested dicts, lists, and tuples. They only touch string values.
Keys, numbers, booleans, `None`, and the surrounding structure are preserved,
except 4+ digit values under credential keys when `secrets_assignment` is on.
Unknown types pass through unchanged. `clean_json` applies the strategy to string
values and keyed secrets, and uses one `TokenMap` for the whole object, so with
`stable_tokens=True` two different DNIs in two fields become `{{ES_DNI_1}}` and
`{{ES_DNI_2}}`. Its `token_map=` argument follows the same rules as on `clean()`.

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

A BIC made only of letters (`DEUTDEDB`) is redacted only after `BIC`, `SWIFT`,
`bank` or `IBAN` on the same line, since it is spelled like `DATABASE`. In
`clean_json` and `scan_json` the dict key a string sits under counts too. A string
uses its own key, a string in a list (at any depth) uses the key that holds the
list, and a nested dict uses its own keys. `{"bic": "DEUTDEDB"}` and
`{"swift": [["DEUTDEDB"]]}` are redacted; `{"x": {"y": "DEUTDEDB"}}`,
`["DEUTDEDB"]` and camelCase keys such as `{"bicCode": "DEUTDEDB"}` are not, while
`bic_code` and `swift-code` are. BICs with a digit (`CITIUS33`) match anywhere.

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

The `secrets` region (API keys, tokens, private keys, credentials in URLs,
command-line arguments and assignments) is off by default. `piigex.presets.SECRET_DETECTORS` is a tuple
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
- Short keywords (`pass`, `pwd`, `auth`, `pin`, `contraseña`, access, private,
  encryption, signing and account keys) count only
  at the start of a key word, so `DB_PASS` and `redisPass` match but `bypass` does
  not. Long keywords (password, passwd, passphrase, secret, token, api key, credentials) also match
  when glued to letters in front, as in `PGPASSWORD` or `clientsecret`.
- Keys whose last word is a setting such as `timeout`, `port`, `count`, `type` or
  `endpoint` are not credentials (`auth_timeout`, `token_endpoint`). Neither is an
  encryption, signing or account key followed by `id`, `name`, `alias`, `version`, `arn`,
  `alg`, `path` or `file` (`encryption_key_id`).
- Code on one line gets three narrow rules (see
  [Redacting AI transcripts](transcript.md#secrets-in-code) for the full list).
  A closing bracket that belongs to a call before the key stays outside the value,
  so `f(token=abc123def)` keeps its `)`. Inside an argument list, `str`, `bytes`,
  `int`, `bool`, `Any`, `SecretStr`, `SecretBytes` and `Optional[...]` of those are
  types, not secrets. In `key: T = value` the value is redacted, and so is `T`
  unless it is one of those types.
- When the value ends in another credential key, that key's value is redacted too:
  `token=password: hunter22` redacts `password:` and `hunter22`.
- `password` is not a placeholder here, so `password=password` is redacted. In a
  URL (`postgres://user:password@db/x`) `secrets_url_credentials` still leaves it.

### What `secrets_cli_password` reads

`secrets_cli_password` redacts the secret in a command-line argument and keeps the rest
of the command: `curl -u bob:hunter22` becomes `curl -u bob:{{SECRETS_CLI_PASSWORD}}`.
It reads four forms:

- A long option whose name ends in a credential word, followed by a space and the value,
  with any command: `--password`, `--db-password`, `--pass`, `--passphrase`, `--token`,
  `--secret`, `--api-key`, `--access-key`, `--secret-key`, `--auth-key`,
  `--encryption-key`, `--signing-key`, `--account-key` and `--oauth2-bearer`.
  `--private-key` counts only before 32 or more hex digits, since it usually takes a
  path. The value needs 4 characters. The `=` form belongs to `secrets_assignment`.
- The short options of known commands: `curl -u` and `-U` (also `--user` and
  `--proxy-user`), `mysql -pX` and its tools, `mariadb -pX`, `sshpass -p`, `redis-cli -a`,
  `mongosh -p` and its tools, and `-p` after `login` in `docker`, `podman`, `nerdctl`,
  `buildah`, `skopeo`, `helm`, `oras`, `crane`, `az` and `oc`, or after `twine upload`.
- The quoted password of an SQL statement: `CREATE` or `ALTER` `USER`, `ROLE`, `LOGIN` or
  `GROUP` with `PASSWORD 'x'` or `IDENTIFIED BY 'x'`, `GRANT ... TO u IDENTIFIED BY 'x'`
  and `SET PASSWORD FOR u = 'x'`. `PASSWORD = 'x'` belongs to `secrets_assignment`. A
  quoted word without such a statement in front (`the password 'field'`) is left, and so
  is an unquoted password.
- The quoted string after PowerShell's `ConvertTo-SecureString`.

Variables (`$PASS`, `${X}`, `$(cmd)`), placeholders (`<password>`, `PASSWORD`), another
option, port mappings, common words of help text (`--token is required`) and, after
options that end in `key`, a path that starts with `./`, `../` or `~/` or a key file such
as `server.pem` are left. So is
`curl -u user:password`, as in a URL. A value on the next line and options given as a
list of strings (`["--password", "x"]`) are not read.

An unquoted `;` or `|` ends the value and stays, as in the shell. Text glued to it is
redacted too, since it may be the rest of a password: `-p hunter22;mkdir` becomes
`-p {{SECRETS_CLI_PASSWORD}};{{SECRETS_CLI_PASSWORD}}`. The name of a known command is
not: `-p hunter22;docker login -p x` is read as two commands. Quote a password that holds
a separator.

The `=` form is different: in `--password=x; mkdir -p out`, `secrets_assignment` redacts
the `;` with the value, and the value of a `-p` or `-a` in the next command may be
redacted too.

## `TokenMap`

```python
from piigex import TokenMap

tm = TokenMap()
tm.get("intl_iban", "es9121000418450200051332")  # -> 1 (first time)
tm.get("intl_iban", "es9121000418450200051332")  # -> 1 (same input)
tm.get("intl_iban", "de89370400440532013000")    # -> 2 (new input)
tm.reset()  # counters, seen-set and recorded values cleared
```

Each time `clean()` or `clean_json()` hands out a token through a map, the map records
the token string, the detector and the first raw value seen. `to_map()` returns them in
the format `restore` reads, the same one the transcript redactor writes:

```python
tm = TokenMap()
s = Scrubber(stable_tokens=True)
out = s.clean("DNI 12345678Z", token_map=tm)
tm.to_map()
# {"piigex_map": 1, "piigex_version": "1.0.0",
#  "warning": "Contains the original values. Keep it local.",
#  "tokens": {"{{ES_DNI_1}}": {"kind": "es_dni", "value": "12345678Z"}}}
restore(out, tm.to_map())  # -> "DNI 12345678Z"
```

The map holds the original values, so keep it local. A spaced and a compact form of one
value share a token, and the map keeps the first form, which `restore` puts back for
both. If one token string would stand for two different values, the map raises
`ValueError` naming the detector, never the value. With a hash that means a digest
collision, which `length >= 12` makes unlikely. With the counter it happens only when
two custom detectors share a `token` name; give each custom detector its own. A
`TokenMap` must not be shared between threads.

## `TranscriptRedactor` and `restore`

```python
from piigex import TranscriptRedactor, restore

r = TranscriptRedactor(
    names=["Marta Núñez"], self_identity=False, redact_remotes=False,
    detectors=None, exclude=None, regions=None, prefer=None, secrets=True, keep=(),
)
result = r.redact_file("session.jsonl")  # or redact_text(s), redact_bytes(b), redact_json(obj)
# redact_text, redact_bytes and redact_file take format= ("auto", the default, "jsonl", "json" or "text");
# redact_text and redact_bytes also take filename= to help detect the format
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

`detectors`, `exclude`, `regions` and `prefer` are checked as for `Scrubber` when
the redactor is created. The `secrets` detectors join every selection unless
`secrets=False`, so `regions=["secrets"]` is fine here. With `secrets=False` it
raises `ValueError` saying that the two options conflict.

`restore` returns a `str` subclass with two counters. The API never raises on audit
failures; check `result.report["audit"]["failures"]`. See [transcript.md](transcript.md)
for what is redacted, the map format and the audit.

`restore` also takes maps from `TokenMap.to_map()` and `piigex scrub --map`. It looks up
every `{{...}}` string of letters, digits and underscores in the map, so hash digests
work, and it matches keys of a custom `token_format` such as `[ES_DNI_1]` literally,
longest first. A literal key needs a delimiter on each side: with `token_format="{name}"`
the key `ES_DNI_1` would also replace the start of `ES_DNI_12`. So when a `TokenMap` is
used (`Scrubber(token_map=...)`, `clean(..., token_map=...)` or `piigex scrub --map`),
`token_format` must contain `{name}` with a character right before it and right after it
that is not a letter, a digit or `_`; otherwise `ValueError`. Without a map, any format
works as before. `.unknown` counts strings shaped like counter tokens (`{{ES_DNI_7}}`)
that are not in the map. `restore(clean(text), tm.to_map())` gives back `text` when each
value occurs in one raw form. A counter token that the input already contains keeps its
number to itself: with a literal `{{ES_DNI_1}}` in the text the first DNI becomes
`{{ES_DNI_2}}`, and `restore` leaves the literal alone. `clean_json` looks for such
literals in the whole object, keys included, before it numbers anything, and a
`TokenMap` remembers them for later calls. A literal in a later text that equals a token
the map has already given out is taken for that token and restored to its value, which is
what you want when the text was scrubbed with the same map before. Literals are looked for
in the scrubber's own `token_format` only, so scrubbers that share a map should share the
format, and a format that repeats a whole token back to back (`{{{name}}}{{{name}}}`) can
still confuse a literal with a token next to it.

`restore` works on text. In JSON output, a value with `"`, `\` or a control character is
inserted raw and can break the JSON, and an integer secret comes back as a string.

## Registry helpers

```python
from piigex.detectors import get_registry, get_detectors

registry = get_registry()              # dict[str, Detector] of all loaded detectors
default_set = get_detectors()          # the same filtering Scrubber() would apply
es_only = get_detectors(regions=["es"])
```

`get_detectors` accepts the same `names`, `regions`, `min_feasibility`, and
`exclude` arguments as `Scrubber.__init__`, and raises the same `ValueError` for
unknown entries.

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
whichever detector comes first alphabetically. Collisions among the test samples
are listed in [docs/collisions.md](collisions.md). Using `Scrubber(detectors=[...])` to enable
only the detectors you need removes the ambiguity entirely.

## Token naming

Token strings follow two conventions:

| Category | Convention | Examples |
|---|---|---|
| Regional detectors | `{CC}_{CODE}`: ISO 3166-1 alpha-2 country code, underscore, mnemonic in SCREAMING\_SNAKE\_CASE | `ES_DNI`, `US_SSN`, `GB_NINO`, `FR_SIREN` |
| International detectors | Unprefixed mnemonic | `IBAN`, `EMAIL`, `MAC`, `BIC`, `CREDIT_CARD`, `EU_VAT`, `IPV4`, `IPV6` |

The one exception is `INTL_PHONE_E164`, which carries an explicit `INTL_` prefix
to avoid a `PHONE` collision with the eight regional phone detectors
(`BE_PHONE`, `DE_PHONE`, `ES_PHONE`, `FR_PHONE`, `IT_PHONE`, `PT_PHONE`,
`NL_PHONE`, `US_PHONE`). All other international tokens are unambiguous without
a prefix.

The raw token string (e.g. `US_SSN`) is stored in `Match.token`. The formatted
placeholder (e.g. `{{US_SSN}}`) is produced by the `token_format` at render
time and can be changed without touching detector code.
