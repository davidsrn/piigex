# Command-line interface

The package installs a `piigex` console script and is also runnable as
`python -m piigex`. Both forms expose four subcommands:

```text
piigex scrub [IN]              # read IN or stdin, write the redacted output to stdout or -o
piigex scan [IN]               # read IN or stdin, write JSON matches to stdout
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
| `IN` | the file to read; `-` or nothing reads standard input |
| `--detectors NAME[,NAME...]` | run only the named detectors (overrides defaults) |
| `--exclude NAME[,NAME...]` | drop named detectors from the active set |
| `--regions CODE[,CODE...]` | restrict the default set to these ISO-2 region codes (e.g. `es,intl`); codes are case-insensitive |
| `--prefer CODE_OR_NAME[,...]` | break equal-length label ties in favour of these regions or detectors (e.g. `us,gb`); case-insensitive |
| `--min-feasibility {high,medium,low}` | drop default detectors weaker than this tier (default: `medium`) |
| `--no-validate` | skip checksum validation; redact every shape-level match |
| `--stable-tokens` | replace repeated values with `{{TOKEN_1}}`, `{{TOKEN_2}}`, ... (per input) |
| `--token-format FORMAT` | placeholder template. `{name}` is replaced by the token (default `{{{name}}}`) |
| `--json` | parse the input as JSON; scrub string values, preserve structure |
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
`--detectors es_dni,` is the same as `--detectors es_dni`. A `--detectors` list made
only of empty entries, such as `--detectors ,`, selects nothing and exits with status 2
and `piigex: no detectors selected`; `--detectors ""` counts as not given.

The input is decoded the same way by every command, whatever the locale is (the full
rules are under Encodings in [transcript.md](transcript.md#encodings)). UTF-16 and
UTF-32 are read when the input starts with their byte order mark, which is what Windows
PowerShell 5 `>` and `Out-File` write. Anything else is read as UTF-8. Input that is
not valid UTF-8 is scored: a file that reads as Windows-1252 is read that way, so
accented names match. `scrub` (like `transcript`) then prints
`piigex: note: input read as Windows-1252` on stderr; `scan` prints no note. Otherwise the bytes that are not UTF-8 are kept as they are. `scrub` writes the
output in the input's encoding, with the same byte order mark, so only the identifiers
change. A UTF-8 byte order mark is kept too. A leading run
of byte order marks counts as one mark and is kept as it is. Line endings are kept.
Input of at least 8 bytes without a UTF-16 or UTF-32 byte order mark, where more than
half of the bytes at one position in every 2 or every 4 are NUL (UTF-16 or UTF-32
without a mark), exits with status 2 and nothing written. Leading UTF-8 byte order
marks are skipped before this check. Other NUL characters are kept, so text such as
a `find -print0` list passes. A `-print0` list made only of one-letter names, such as
`./a`, `./b`, `./c`, has a NUL at every fourth byte and is refused. Before 0.9.0 `scrub`
used the locale encoding, which is often Windows-1252 on Windows.

With `--json` the input must be UTF-8, with or without a byte order mark, or UTF-16 or
UTF-32 with one. Other bytes exit with status 2 and nothing written. The JSON output is
always UTF-8 without a byte order mark.

An input, output or map path that is a directory, or an output or map whose directory
does not exist, exits with status 2 before anything is read or written. The message
names the path, for example `piigex: cannot write out/x.txt: no such directory;
nothing written` or `piigex: cannot read notes: is a directory`.

### Reversible scrub

`--map` writes a map of the tokens and the original values, in the format
`piigex restore` reads:

```sh
piigex scrub -o shared.log --map shared.map.json < app.log
piigex restore reply.txt --map shared.map.json
```

The map holds the original values; keep it local. It is written to a temporary file and
renamed into place before the output, like the transcript command does. `scrub` refuses,
with exit status 2 and nothing written, when `--map` is `-`, the same file as `-o`, the
input (`IN`, or the file standard input reads from: `--map in.txt < in.txt`), or the
file standard output goes to (`--map out.txt > out.txt`). It also refuses `-o` when it
is the input, and refuses writing to standard output when it is closed (use `-o`) or
reading standard input when that is closed. Two new paths that differ only in case, such
as `out.json` and `OUT.json`, are taken as one file when their directory ignores case,
as on Windows and by default on macOS. With `--map`, `--token-format` must put a
character that is not a letter, digit or `_` right before and right after `{name}`, such
as `[{name}]`, so `restore` can tell where a token ends. If writing to standard output
fails, the map is put back as it was. A counter token already in the input, such as a
literal `{{ES_DNI_1}}` in a template, keeps its number to itself, so `restore` leaves it
alone. When the input is not plain UTF-8 (Windows-1252, UTF-16, UTF-32, or UTF-8 with
bytes that are not UTF-8), the map records `source_encoding`, so `restore` reads the
reply the same way and writes it back in that encoding with the same bytes. A UTF-8 byte
order mark needs no record, because the reply carries it.

On POSIX a new map is created with mode 0600, so only you can read it. A new output
follows the umask, and an output that already exists keeps its mode. When a run is
rolled back, the previous file comes back with its previous mode.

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

`scan` reads `IN`, or standard input when `IN` is `-` or not given, and decodes it as
`scrub` does. The output is always UTF-8 JSON. `start` and `end` count code points in
the decoded text after the leading run of byte order marks; in a file read as
Windows-1252 that is one per byte. `scrub` keeps that run, so the offsets index the
`scrub` output after it. Line endings are kept, so each `\r` of a CRLF line ending
counts as one. With `--json`, input that is neither UTF-8 nor UTF-16 or UTF-32 with a
byte order mark exits with status 2 and `piigex: JSON input must be UTF-8`.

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

## Windows

Windows PowerShell 5 re-encodes text in a pipe with `$OutputEncoding`, which is ASCII
by default. `Get-Content notes.txt | piigex scrub` therefore turns every accented
letter into `?` before piigex sees it. Pass the file as an argument instead:

```powershell
piigex scrub notes.txt -o notes.scrubbed.txt --map notes.map.json
piigex scan notes.txt
```

PowerShell 7 (`pwsh`) pipes keep the accents, and
`cmd /c "piigex scrub < notes.txt > out.txt"` passes the bytes through unchanged. In
PowerShell 5 always write `scrub` and `transcript` output with `-o OUT`, because `>` and
`|` re-encode piigex's output too (`scan` output is ASCII JSON, so it is safe). piigex reads UTF-16 files, which is what PowerShell 5 `>` and `Out-File` write, and
writes them back as UTF-16 with the same byte order mark.

## Exit codes

- `0`: success.
- `1`: `piigex transcript` strict audit failure.
- `2`: an argparse argument error, an unknown detector name or region code, a
  region with only opt-in detectors, `--regions secrets` with `--no-secrets`, a
  selection with no detector (`--detectors ,` included), a refused path, a path that
  is a directory or whose directory does not exist, a failed read or write (a closed
  standard stream or a closed pipe included), a map that is not valid JSON, input that
  looks like UTF-16 or UTF-32 without a byte order mark, `scrub --json` or
  `scan --json` input that is not UTF-8 (`piigex: JSON input must be UTF-8`), or
  invalid JSON input to either (`piigex: invalid JSON input ...`).

When standard error cannot be written either, or when `--help` or `--version` cannot be
written, Python itself ends with status `120`.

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
