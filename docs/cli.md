# Command-line interface

The package installs a `piigex` console script and is also runnable as
`python -m piigex`. Both forms expose four subcommands:

```text
piigex scrub                   # read stdin, write the redacted output to stdout or -o
piigex scan                    # read stdin, write JSON matches to stdout
piigex transcript IN           # redact a chat transcript; -o OUT, --map MAP
piigex restore IN --map MAP    # put the original values back; -o OUT
```

`piigex --version` prints the piigex and python-stdnum versions, for example
`piigex 1.0.0 (python-stdnum 2.2)`, and exits 0.

## `piigex scrub`

Replaces every validated PII match with its placeholder token.

```sh
echo "DNI 12345678Z and IBAN GB29NWBK60161331926819" | piigex scrub
# DNI {{ES_DNI}} and IBAN {{IBAN}}
```

### Options

| Flag | Description |
|---|---|
| `--detectors NAME[,NAME...]` | run only the named detectors (overrides defaults) |
| `--exclude NAME[,NAME...]` | drop named detectors from the active set |
| `--regions CODE[,CODE...]` | restrict the default set to these ISO-2 region codes (e.g. `es,intl`); codes are case-insensitive |
| `--prefer CODE_OR_NAME[,...]` | break equal-length label ties in favour of these regions or detectors (e.g. `us,gb`); case-insensitive |
| `--min-feasibility {high,medium,low}` | drop default detectors weaker than this tier (default: `medium`) |
| `--no-validate` | skip checksum validation; redact every shape-level match |
| `--stable-tokens` | replace repeated values with `{{TOKEN_1}}`, `{{TOKEN_2}}`, ... (per stdin) |
| `--token-format FORMAT` | placeholder template. `{name}` is replaced by the token (default `{{{name}}}`) |
| `--json` | parse stdin as JSON; scrub string values, preserve structure |
| `-o, --output OUT` | write the output to this file instead of stdout |
| `--map MAP` | write the token map for `piigex restore` to this file; implies `--stable-tokens` |

Each name or code given to `--detectors`, `--exclude`, `--regions` or `--prefer`
must exist. An unknown one stops the command with exit status 2 and a message such
as `piigex: unknown detector name(s) in --detectors: 'es_dnii'` before any input
is read or any file written. The same happens when `--regions` names a region
whose detectors are all opt-in, such as `il` or `secrets` (the message lists them
so you can pass them to `--detectors`), and with `piigex: no detectors selected`
when the selection leaves no detector. A selection with several problems reports
them all in one message, unknown names first. Empty entries in these lists are skipped, so
`--detectors es_dni,` is the same as `--detectors es_dni`.

Input is read as UTF-8 whatever the locale is (a UTF-8 byte order mark is dropped).
Bytes that are not valid UTF-8 are kept as they are and written back unchanged, so a
Windows-1252 file comes out with its own bytes, only the identifiers replaced. Line
endings are kept too. Before 0.9.0 `scrub` used the locale encoding, which is
often Windows-1252 on Windows. With `--json` the input must be UTF-8, as RFC 8259 asks;
other bytes exit with status 2 and nothing written.

### Reversible scrub

`--map` writes a map of the tokens and the original values, in the format
`piigex restore` reads:

```sh
piigex scrub -o shared.log --map shared.map.json < app.log
piigex restore reply.txt --map shared.map.json
```

The map holds the original values; keep it local. It is written to a temporary file
and renamed into place before the output, like the transcript command does. `scrub`
refuses, with exit status 2 and nothing written, when `--map` is `-`, the same file as
`-o`, the file standard input reads from (`--map in.txt < in.txt`), or the file
standard output goes to (`--map out.txt > out.txt`). It also refuses `-o` when it is
the file standard input reads from, and refuses writing to standard output when it is
closed (use `-o`). With `--map`, `--token-format` must put a character
that is not a letter, digit or `_` right before and right after `{name}`, such as
`[{name}]`, so `restore` can tell where a token ends. If writing to standard output
fails, the map is put back as it was. When the input has bytes that are not UTF-8, the
map records `source_encoding`, so `restore` reads the reply the same way and puts the
bytes back unchanged.

### Examples

Region-scoped scrub:

```sh
cat customer-notes.txt | piigex scrub --regions es,intl
```

Stable tokens for log correlation:

```sh
cat app.log | piigex scrub --stable-tokens > scrubbed.log
```

Custom token shape:

```sh
echo "Card 4111111111111111" | piigex scrub --token-format '[REDACTED:{name}]'
# Card [REDACTED:CREDIT_CARD]
```

JSON in, JSON out:

```sh
cat payload.json | piigex scrub --json
```

## `piigex scan`

Reports each match as a JSON object on stdout. Does not modify the input.

```sh
echo "Email: alice@example.com" | piigex scan
# [{"name": "intl_email", "token": "EMAIL", "start": 7, "end": 24,
#   "value": "alice@example.com", "valid": true, "path": ""}]
```

### Options

`scan` accepts the same filtering flags as `scrub`: `--detectors`,
`--exclude`, `--regions`, `--prefer`, `--min-feasibility`, `--no-validate`, `--json`. The
output is a JSON array of matches.

Standard input is read as UTF-8, as `scrub` reads it, and a UTF-8 byte order mark is
dropped. `start` and `end` count code points in the decoded text after the mark. Line
endings are kept, so each `\r` of a CRLF line ending counts as one. With `--json`,
input that is not UTF-8 exits with status 2 and `piigex: JSON input must be UTF-8`.

With `--json`, the input is parsed as JSON, the structure is walked, and the
`path` field on each match indicates where the value was found:

```sh
echo '{"user": {"iban": "GB29NWBK60161331926819"}}' | piigex scan --json
# [{"name": "intl_iban", ..., "path": "user.iban"}]
```

## `piigex transcript` and `piigex restore`

Redact an AI chat transcript file and restore replies from the local map:

```sh
piigex transcript session.jsonl -o shared.jsonl --map session.map.json
piigex restore reply.txt --map session.map.json
```

Options for naming people:

| Flag | Description |
|---|---|
| `--name "FULL NAME"` | redact this person in every form; repeat for more people |
| `--names-file FILE` | redact every person listed in `FILE`, one full name per line; `#` lines are skipped |
| `--keep "FULL NAME"` | never take this whole name for a person when it is found automatically (a place, product or team) |
| `--keep-file FILE` | read `--keep` names from `FILE`, one per line |
| `--self` | also redact this machine's git user name, OS account and host name |

The other options, refusal rules and exit codes are in [transcript.md](transcript.md).
`piigex restore` also takes maps written by `piigex scrub --map`.

## Exit codes

- `0`: success.
- `1`: `piigex transcript` strict audit failure.
- `2`: an argparse argument error, an unknown detector name or region code, a
  region with only opt-in detectors, `--regions secrets` with `--no-secrets`, a
  selection with no detector, a refused path, a failed write, `scrub --json` or
  `scan --json` input that is not UTF-8 (`piigex: JSON input must be UTF-8`), or
  invalid JSON input to either (`piigex: invalid JSON input ...`).

Validation failures inside a payload do not affect the exit code. They just produce
matches with `valid: false`.

## Piping patterns

Scrub a directory of logs in place (Unix):

```sh
for f in logs/*.log; do
  piigex scrub < "$f" > "$f.scrubbed" && mv "$f.scrubbed" "$f"
done
```

Pre-process before sending to an LLM:

```sh
read -r prompt
echo "$prompt" | piigex scrub | curl -d @- https://api.example.com/chat
```
