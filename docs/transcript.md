# Redacting AI transcripts

`piigex transcript` and `TranscriptRedactor` redact a chat transcript on your own
machine so you can share it. Only the redacted copy is meant to leave the machine.
Who said what stays readable:

- Roles (`user`, `assistant`, `system`, `tool`) and the file structure are not touched.
- Each person gets one token for the whole file. `{{PERSON_1}}` is the same person in
  turn 3 and turn 400, whether the text says "Marta Núñez", "Marta", "Núñez", "marta"
  or "Marta's".
- OS account names become `{{USER_n}}` and machine names `{{HOST_n}}`, in paths, shell
  prompts and the folder names Claude Code writes.
- Every default piigex detector runs too, with numbered tokens (`{{IBAN_1}}`,
  `{{ES_DNI_2}}`). Pasted API keys and passwords are caught by the `secrets` detectors,
  which are on by default here.

A local map file records which original value each token stands for, so you can put
the values back into an AI reply that quotes the tokens.

All names, accounts and hosts on this page are fictional.

## Quick start

Command line:

```sh
piigex transcript session.jsonl -o session.redacted.jsonl --map session.map.json
piigex restore reply.txt --map session.map.json
```

Python:

```python
from piigex import TranscriptRedactor, restore

r = TranscriptRedactor(names=["Ana Ruiz"])
result = r.redact_file("session.jsonl")
result.text        # redacted transcript, same format as the input
result.token_map   # the map, as a dict (keep it local)
result.report      # counts per token kind and the audit result, never values

print(restore("{{PERSON_1}} asked about {{IBAN_1}}", result.token_map))
```

`redact_text(text, format="auto")` takes a string and `redact_json(obj)` takes Python
objects and returns them in `result.data`. See
[examples/transcript_redact.py](../examples/transcript_redact.py) for a full run.

## Formats

`--format auto` (the default) picks one of these:

| Format | Detected when | Examples |
|---|---|---|
| `jsonl` | the file ends in `.jsonl`, or most non-blank lines are JSON objects | Claude Code sessions, Codex CLI sessions |
| `json` | the whole input is one JSON object or array | ChatGPT `conversations.json`, Claude.ai exports, a list of `{"role", "content"}` messages, where `content` is a string or a list of `text`, `input_text` or `output_text` blocks |
| `text` | anything else | plain chat logs, markdown exports |

JSON is edited in place: only string values that change are rewritten, so key order,
spacing, numbers and the rest of the file stay byte for byte the same. The output is
parsed again and compared with the input before anything is written. CRLF line
endings are kept. A JSONL line that is not valid JSON is redacted as plain text and
counted in the report.

### Encodings

These rules apply to every command: `transcript`, `restore`, `scrub` and `scan`. The
differences for `scrub` and `scan` are in the last item.

- Input is read as UTF-8, with or without a byte order mark. UTF-16 and UTF-32 are read
  when the file starts with their byte order mark (Windows PowerShell 5 writes UTF-16
  this way). The output is written in the same encoding, with the same mark.
- A leading run of byte order marks, such as the two U+FEFF that Windows PowerShell 5
  can put in front of piped UTF-8, counts as one mark. It is kept in the output byte
  for byte and skipped before the format is detected and the input parsed, so the
  first JSONL line still parses. A U+FEFF anywhere else is left alone.
- A file that is not valid UTF-8 is scored. When it decodes cleanly as Windows-1252
  and has more bytes that are invalid in UTF-8 than valid UTF-8 multi-byte characters
  (leading UTF-8 byte order marks do not count), it is read as Windows-1252, which
  is common for older Windows logs. A few valid-looking pairs such as "É" before a
  no-break space or a curly quote do not change that. The note "input read as
  Windows-1252" is printed and the output is written as Windows-1252, after the byte
  order mark if there was one. When such a file also holds valid UTF-8 characters, the
  audit reads the output back as UTF-8 too: a name or identifier there that touches one
  of those characters is a `stray_bytes` failure, so a UTF-8 name in a mostly
  Windows-1252 file fails closed instead of passing unredacted.
- Otherwise the file is treated as mixed: mostly UTF-8 with some stray bytes. The
  stray bytes are kept unchanged in the output, the rest is scanned as UTF-8, and a
  note gives the number of bytes. The audit then fails closed: it reads every value
  and key that holds stray bytes as Windows-1252 and looks for names (including
  `--name` values and names found in that reading), accounts, hosts and identifiers.
  Any match that touches a stray byte is an audit failure of kind `stray_bytes`. The
  CLI then exits 1, writes nothing and asks you to convert the file to UTF-8;
  `--no-strict` writes the output anyway with a warning. Stray bytes that hold
  nothing sensitive pass.
- When the input was not plain UTF-8, the map records it in `source_encoding`
  (`cp1252`, `utf-8+surrogateescape` for the mixed case, or `utf-16-le`,
  `utf-16-be`, `utf-32-le`, `utf-32-be`), and `report["encoding"]` has the same value. `piigex restore` then reads and writes the
  reply in exactly that encoding, so restoring the redacted file gives back the
  original bytes when every token stands for one written form. A reply that is
  clearly in another encoding (it does not decode in the recorded one, its byte order
  mark differs, or it is UTF-8 with characters such as "é" or "¿" that Windows-1252
  text does not produce while the map says Windows-1252) is detected as usual, with a
  note. When a restored value has a
  character that Windows-1252 lacks, the output is written as UTF-8 with a note. The
  Python `restore()` works on text and ignores this key.
- Input that contains NUL characters is refused with exit status 2 and nothing is
  written. This is usually UTF-16 or UTF-32 without a byte order mark, or a binary
  file. A UTF-16 or UTF-32 file whose length does not fit the encoding is refused
  the same way.
- `scrub` and `scan` decode their input with the same rules, and `scrub` writes it
  back the same way and records `source_encoding` in its map. They have no leak
  audit, so stray bytes are kept without the `stray_bytes` check. They keep NUL
  characters and refuse only input of at least 8 bytes without a UTF-16 or UTF-32
  byte order mark where more than half of the bytes at one position in every 2 or
  every 4 are NUL, as in UTF-16 or UTF-32 without a mark. Leading UTF-8 byte order
  marks are skipped before this check. With `--json` they take UTF-8, with or without a byte
  order mark, or UTF-16 or UTF-32 with one, and write UTF-8.

## What is redacted

- Names, once a name has been found (see below), in every form: full name, first or last
  name alone, any case, with accents removed, ALL CAPS, joined by `_`, `-` or `.`
  (`Marta_Nunez_CV.pdf`), and inside JSON or URL escapes.
- Account names in `C:\Users\<name>\`, `/home/<name>/`, `/Users/<name>/`, shell prompts
  such as `mnunez@workbox:~$` or `ana@Anas-MacBook-Pro project %` and GitHub noreply
  addresses, and in Claude Code project folder names (`C--Users-mnunez-repo`) once the
  account is known. An account that matches a person (`mnunez` for Marta Núñez) keeps
  its own `{{USER_n}}` token, and the map links it to that person with a `"person"`
  field. Inside a path, prompt or folder name the account wins over the person's name,
  so `C:\Users\marta\` becomes `C:\Users\{{USER_1}}\` and restores to `marta`. Where
  a longer form of the person's name runs past the account (`/home/Yılmaz'dır/src`), or
  the account is cut off at a letter the path reader does not take (`/home/m.núñez/x`),
  the person token stays in the path and restores to the name.
- Host names from shell prompts, Windows default names (`DESKTOP-AB12CD3`) and names
  ending in `.local`, `.lan`, `.internal`, `.corp` or `.home.arpa`. The first label of a
  dotted host name is redacted too, with the same token, when it holds a digit and a
  letter: once `build-07.example.internal` is known, `build-07` in a log line becomes
  `{{HOST_1}}` as well. For the `--self` host the first label always counts, so
  `workbox.example.com` also redacts `workbox`.
  `ssh`, `mosh`, `scp`, `sftp` and `rsync` targets give `{{USER_n}}@{{HOST_n}}`:
  `ssh mnunez@workbox` becomes `ssh {{USER_1}}@{{HOST_1}}`.
- Every identifier the default `Scrubber` finds, plus the `secrets` detectors. A JSON
  value under a key such as `password`, `token` or `api_key` is replaced as a whole.
- Large integers (6 or more digits) stored as JSON numbers. A replaced number becomes a
  JSON string holding the token.

## Identity lines

Lines that pair a name with an address, a commit or a role are anchors as well. They count
in tool output and code blocks too, except the "This is ... from" introduction, which
counts only in the conversation.

| Shape | Example |
|---|---|
| Name before an email | `Jo Park <jo@example.com>`, `git log --format='%an <%ae>'`, `On Mon, 2 Nov 2026, Ana Ruiz <ar@example.com> wrote:` |
| Mail headers | `From: Ruiz, Ana <ar@example.com>`, `To: Ana Ruiz <ar@example.com>, Ion Popescu <ip@example.com>` |
| `git shortlog` | `42<TAB>Jo Park` then `17<TAB>Anna Kowalska`; `Ana Ruiz (3):` above an indented subject |
| `git blame` | `3f1c2a9e (Anna Kowalska 2026-10-01 12:00:00 +0200  3) x = 1`; porcelain `author` lines followed by `author-mail` |
| Header keys | `owner: Ana Ruiz`, `**Owner:** Ana Ruiz`, a YAML list under `maintainers:`, CITATION.cff `given-names` and `family-names` |
| CSV | a `name,email` header and its rows; a two-field row such as `Ana Ruiz,ana@example.com` |
| Introduction | `This is Marta Núñez from accounting.` |
| JSON | `firstName` with `lastName`, `name` under `contact`, `customer`, `attendees` and similar keys, `name` or `displayName` next to an email, `"authors": ["Ana Ruiz"]` |

The name has to be 2 to 4 words. A single word (`Anna <anna@example.com>`, `reviewers: Jo,
Ana`) registers nothing, but it is still redacted when it belongs to a known person. A title
stays outside the token: `Dr Ana Ruiz <ar@example.com>` becomes `Dr {{PERSON_1}}
<{{EMAIL_1}}>`. Middle initials are dropped from the name, and in mail headers, quoted display
names and quoted CSV name fields a `Last, First` name is turned around. The name as written
still becomes one token, so `From: Ruiz, Ana M. <ar@example.com>` gives `From: {{PERSON_1}}
<{{EMAIL_1}}>` for the person "Ana Ruiz". An initial never becomes an alias, so "See M.
Dupont" stays as it is.

Display names of teams, services, companies and calendars (`Support Team`, `Release Bot`,
`Acme Holdings`, `Google Calendar`) are not people, and neither are stand-ins such as `Foo
Bar`, `Test User`, `Max Mustermann` or `John Doe`. An address whose local part starts with
`noreply`, `no-reply`, `donotreply`, `mailer-daemon`, `postmaster` or `bounce` gives no name.

A few rules keep look-alike output out:

- Shortlog lines count only as a block of two or more whose counts never go up. A single
  `count<TAB>Name` line and numbered output such as `cat -n` (1, 2, 3) register nothing.
- A header key value is split at `,`, `;`, ` and ` and ` & ` and never turned around, so
  `Author: Ana Ruiz, Ion` registers "Ana Ruiz" only.
- In a CSV block with a header, only the name column is read (`name`, `full name`,
  `contact`, `customer` and similar, or a first-name and a last-name column). City, title
  and company columns are never read. Without a header, only rows of exactly two fields,
  one of them an email, are read.
- In JSON, `displayName` counts only next to an email, because apps and extensions use it
  for product names. `name` under `from` or `to` also needs an email, since trips and routes
  use those keys for places. `username`, `userName`, `login` and `handle` are never names.
- JSON inside text (a tool result, a file the assistant printed, a Python dict) is read
  from its quoted pairs. Two pairs belong together only when no bracket sits between them
  and they are at most 300 characters apart. This holds for a first and a last name, and
  for a `name` or `displayName` and the email next to it.
- In Claude Code's Read output, which numbers every line (`     2→Ana Ruiz <ar@example.com>`),
  the names before an email, mail headers, CSV rows, header keys, YAML lists and
  CITATION.cff pairs are read as if the numbers were not there. Shortlog and blame
  porcelain lines are not read there, and neither is a YAML key indented more than 24
  columns.
- A YAML list may sit under its key or at the key's own column (`maintainers:` then
  `- Ana Ruiz`). It ends at the first line that is neither an item nor indented deeper.
- Words in front of a name are dropped only when they are lowercase, a sentence starter, a
  contact word or a header key word (`Please email Ana Ruiz <...>`, `Hello Ana Ruiz <...>`,
  `Ping Ana Ruiz <...>`, `Maintainer Ana Ruiz <...>`). A capitalized word such as "New" in
  `New York Times <...>` belongs to the display name, so nothing is registered there.

`--keep` drops a name found this way like any other, and the report counts it under `kept`.

## Languages

Self-introductions, "I am" forms, greetings, sign-offs and honorifics are recognized in
fifteen languages: English, Spanish, French, German, Italian, Portuguese, Dutch, Polish,
Czech, Swedish, Danish, Norwegian (Bokmål), Finnish, Romanian and Turkish. All of them are
always on. One example per anchor kind for the last eight:

| Language | Introduction | "I am" | Greeting | Sign-off line | Honorific |
|---|---|---|---|---|---|
| Polish | Nazywam się Anna Kowalska | Jestem Anna Kowalska | Cześć Anna! | Pozdrawiam, | Pani Anna Kowalska |
| Czech | Jmenuji se Jana Nováková | Jsem Jana Nováková | Dobrý den, Jana Nováková, | S pozdravem | Paní Jana Nováková |
| Swedish | Jag heter Sara Lindqvist | Jag är Sara Lindqvist | Hej Sara! | Med vänliga hälsningar | none |
| Danish | Jeg hedder Mette Nielsen | Jeg er Mette Nielsen | Kære Mette, | Med venlig hilsen | none |
| Norwegian | Jeg heter Ingrid Hansen | Jeg er Ingrid Hansen | Hei Ingrid! | Med vennlig hilsen | none |
| Finnish | Nimeni on Aino Virtanen | Olen Aino Virtanen | Hei Aino! | Ystävällisin terveisin | none |
| Romanian | Mă numesc Ioana Popescu | Sunt Ioana Popescu | Bună ziua, Ioana Popescu! | Cu stimă, | Doamna Ioana Popescu |
| Turkish | Benim adım Ayşe Yılmaz | none | Merhaba Ayşe! | Saygılarımla, | Sayın Ayşe Yılmaz |

A sign-off counts when the name is alone on the next non-empty line. As in the other
languages, an "I am" form needs at least two name words, so "Jestem Anna" registers
nothing. Turkish has no "I am" cue because "ben" is also an English given name, and the
bare Turkish "adım" counts only at the start of a line or after `.`, `!`, `?`, `,` or `:`,
since it also means "step". "Pan" and "Pani" need two name words, which keeps "the Pan
Pacific" out. Right after a Polish or Czech greeting one surname is enough: "Cześć Pani
Kowalska,", "Dzień dobry, Panie Nowak," and "Dobrý den, pane Novák," register the surname,
the title stays in clear, and a later "Kowalska" is redacted too. The surname has to be
capitalised and followed by `,`, `!`, `.` or the line end. A listed role, the cities Warszawa,
Kraków, Praha and Brno, or a common word after the title ("Szanowny Panie Dyrektorze,",
"Szanowna Pani Senator,", "Cześć Pani Doktor,") registers nothing. Other place names
register as a surname ("Cześć Pani Gdańsk," redacts "Gdańsk"). A name after one of
these titles ends where a title of any language starts a new name, so "Pan Jan Nowak
Domnul Ion Popescu" gives two people. A title with no name word after it is read as a
surname: "Pan Jan Pan przyszedł" registers "Jan Pan".

Each of these languages has its own weekdays, months, nationalities, words for "everyone"
and "world", polite pronouns and about 300 common words. They are checked only after that
language's own cues, so "Dziękuję Bardzo!", "Hej Världen!" and "Merhaba Dünya!" register
nothing, and an English or Spanish line gives the same result as before. Spellings without
diacritics ("nazywam sie", "multumesc", "benim adim") and the Romanian cedilla letters ("ş",
"ţ") work like the accented ones. A Turkish case ending after an apostrophe is cut, so
"Adım Ayşe Yılmaz'dır" registers "Ayşe Yılmaz" and a later "Yılmaz" is redacted. The same
cut applies after the cues of the first seven languages ("my name is Ayşe Yılmaz'dır"), and
the word with its ending is redacted whole too. It needs at least two letters before the
apostrophe and a lowercase ending, so "O'Brien", "D'Angelo" and "D'arvenne" stay whole, and
an English "'s" is still read as a possessive. A Turkish case ending right after a known name
goes into the token ("Yılmaz'dır" becomes `{{PERSON_1}}`), and `restore` gives the name back
without the ending.

Speaker labels that are the word for "user" or "assistant" in one of these languages
("Użytkownik:", "Asystent:", "Kullanıcı:", "Käyttäjä:", "Användare:", "Bruker:",
"Utilizator:", also written without diacritics) count as role labels, like "User:". They
never register as people. So do the assistant names Perplexity, Cursor and Qwen:
"Qwen:" stays in clear, and a greeting to one of them ("Hi Qwen,") registers nothing.
Assistant names that people also have, such as Siri, Alexa or Bard, are read as names,
so a "Siri:" label can become a token.

## What is not redacted

- Names with no anchor. A name is found from a self-introduction ("my name is", "me
  llamo", "je m'appelle" and so on in fifteen languages, see [Languages](#languages)), a
  greeting at the start of a line or right after a speaker label (`User: Hi Ion,`), a
  sign-off, an honorific, a speaker label in a plain-text log, a git `Author:`
  line, a name field in JSON, an identity line (see [Identity lines](#identity-lines)), or
  `--name`. A name that is only mentioned ("Ana Ruiz asked me") is not found
  unless you pass it with `--name`. Finding names without an anchor needs a language
  model, which piigex does not use.
- Postal addresses. Street names, house numbers and postcodes are free text with no
  checksum, so piigex leaves them alone.
- Conversational cues inside tool output, code blocks, system prompts and injected
  reminders. "my name is" inside a file the assistant read does not register a person,
  but a git `Author:` line or an identity line there does.
- A first or last name that is also a common word (Will, Mark, Rosa) is not redacted on
  its own unless you pass the name with `--name`. The full name is still redacted. A
  curated list of surnames that are also common words is the exception: after
  "Hi Jo Park,", a later "Park" is redacted alone when it is capitalized, while "park" and
  "PARK" stay, and other common-word surnames such as Brown or Rose are redacted only in
  the full name. After a
  greeting, sign-off or honorific, a known given name that is also a common word (Ali, Can,
  Dag, Mark) counts when a surname that is not a common word follows it: "Mr Ali Demir"
  registers "Ali Demir", and a later "Demir" is redacted while "Ali" alone stays, because
  "ali" is also Portuguese for "there". Other common words do not start a name there, so
  "Hello Docker Desktop!" registers nothing. For a person found only through the cues of
  the eight added languages, a word that is common in that language counts the same way:
  after "Jag heter Liv Lindqvist", "Liv" alone is left in place, because "liv" is also the
  Swedish word for "life".
- JSON keys. They are schema, not content. The audit warns when a known name or a
  valid identifier appears in a key.
- Opaque values: UUIDs, timestamps, long base64 blobs such as thinking signatures and
  images, and base64 `data:` URIs. They stay byte for byte the same. The audit warns
  when a known name or a valid identifier appears inside a blob.
- Names inside `type` and `role` values that look like schema words (`"type": "ana_report"`),
  unless the whole value is a known name, account or host. Identifiers in them are
  still redacted.

## Secrets in code

`secrets_assignment` is on in transcript mode and reads `key=value` and `key: value`
wherever the key names a credential, code included. Three rules keep code readable.
Each one looks at a single line. None of them leaves a character of a value in clear,
except a closing bracket that the first rule reads as code: `echo (PASSWORD=Tr0ub4dor)`
keeps its `)`.

- A closing `)`, `]` or `}` at the end of an unquoted value stays in place when the value
  has no partner for it and an opener of the same kind is still open before the key on
  that line. `f(token=abc123def)` becomes `f(token={{SECRETS_ASSIGNMENT_1}})`, and
  `Credentials (user: ana, password: CloudService)` keeps its `)`. Any other character
  at the end stops the rule, so `PASSWORD=Tr0ub4dor);` is redacted whole.
- Inside a call or def argument list (an open `(` right after a name, as in `login(`),
  the types `str`, `bytes`, `int`, `bool`, `Any`, `SecretStr`, `SecretBytes` and
  `Optional[...]` of those are left alone, so
  `def login(username: str, password: str) -> Token:` is unchanged. Elsewhere these
  words are judged like any other value.
- In `key: T = value`, with a space on each side of `=`, the value is redacted as in
  `key = value`, and `T` is redacted too unless it is one of the types above.
  `password: str = "hunter22"` becomes `password: str = "{{SECRETS_ASSIGNMENT_1}}"`.

`password` does not count as a placeholder here, so `password=password` is redacted.

A value that is an expression rather than one quoted string is read string by string.
Each quoted string in it is judged as if it stood alone after the key, and the code
around the strings stays as written.
`password = os.getenv("PW") or "hunter22"` becomes
`password = os.getenv("PW") or "{{SECRETS_ASSIGNMENT_1}}"`, and the same holds for calls
(`SecretStr("hunter22")`), lists, dicts, `or`, `??` and `||` chains, `a if c else b`
and `c ? a : b`.

- A string keeps its quotes and any one- or two-letter prefix from `bBrRuUfF`:
  `SECRET_KEY = b"hunter22"` becomes `SECRET_KEY = b"{{SECRETS_ASSIGNMENT_1}}"`. An
  f-string or a template literal inside an expression is one span.
- `key: T=value` without spaces reads like `key: T = value` when a quote follows `=`,
  on any line, so `f(password: str="hunter22")` and the continuation line of a
  multi-line `def` keep `str`. Inside an argument list the same holds when a letter, `[`,
  `(` or `{` follows `=`. With `=`, a closer, `,` or a space after it, nothing changes:
  `f(token: YWJjZGVmZ2hpams=)` is read as base64 padding.
- Names stay: a string followed by `:` in a dict, the only string in a subscript
  (`os.environ["DB_PASSWORD"]`, `request.headers["Authorization"]`), and a string in
  the first argument of a lookup call, one named `get`, `getenv`, `fetch`, `read`,
  `getpass`, `input` or `prompt`, or starting with `get_`. A later argument is judged:
  `os.getenv("PW", "hunter22")` keeps `PW` and redacts `hunter22`.
- Empty strings, strings under four characters and placeholders such as `changeme`
  stay, as they do after `key=`.
- The value ends at `;`, at a `,` or closing bracket with no partner, at ` #` or ` //`,
  at the end of the line, or 4096 characters after it starts. A `;` ends it even inside
  an open bracket.
- The whole value, from its start to the end of the line or to that 4096-character limit,
  is redacted when a quote opened in it never closes, when a bracket opened in it is
  still open at the end of the line (once a string has been read) or at the limit, or
  when a closing bracket does not match the open one: `password = f("a"] "hunter22")`
  becomes `password = {{SECRETS_ASSIGNMENT_1}}`.
- A plain word at the start of the value, one not followed by `(`, or by `[` holding a
  quoted string, is redacted the same way it is without an expression, whatever follows it.
  In prose that word is often the secret, so `password: hunter22 -> "new pass"` redacts
  both, `password: hunter22[0] + "abcd5678"` redacts `hunter22[0]` and the string, and
  `password = PREFIX + "hunter22"` becomes
  `password = {{SECRETS_ASSIGNMENT_1}} + "{{SECRETS_ASSIGNMENT_2}}"`. A lookup such as
  `cfg["db"] + "abcd5678"` keeps `cfg["db"]` and redacts only the string.
- When the line turns into prose after part of an expression has been read, the
  strings read up to that point are still judged:
  `password: "hunter22" or "abcd5678" (I forget which)` redacts both strings. If the
  prose starts before any operator or string, the earlier output is kept: in
  `The password: hunter22 was in "quotes"`, only `hunter22` is redacted. The value
  stops at the word where the prose starts, so a credential key after it is read on
  its own: `PASSWORD="hunter22" TOKEN=PREFIX+"abcd5678efgh"` redacts the second string
  just as `TOKEN=PREFIX+"abcd5678efgh"` on its own line does.
- A string longer than 4096 characters is not judged, the same limit as after `key=`.

Some code is still redacted on purpose, because a Markdown-quoted password
(`` password: `S3cretP4ss` ``) looks the same as a command, and a password can be any
word:

- `const token = await getToken();` loses `await`.
- `export OPENAI_API_KEY=$(cat ~/.openai)` loses `$(cat`.
- ``secret = `cat key.txt` `` loses `` `cat ``.
- `api_key=api_key`, `auth: AuthConfig` and `def f(api_key=api_key):` lose the value
  after the key, `api_key):` included in the last one.
- A string passed by keyword to a call is judged like any other, so
  `password = Field(..., description="Your password")` loses `Your password`, and
  `password = getpass(prompt="Password: ")` loses `Password: `.

Strings on the lines after an open bracket are not read. In

```python
api_key: SecretStr = Field(
    default="hunter22",
)
```

`hunter22` stays, because `default` does not name a credential.

Passwords in command-line arguments (`curl -u bob:hunter22`, `mysql -phunter22`,
`--password hunter22`) belong to `secrets_cli_password`, also on in transcript mode. See
[What `secrets_cli_password` reads](api.md#what-secrets_cli_password-reads).

## Names you know and names to keep

When you already know who is in a transcript, put them in a names file instead of
repeating `--name`:

```sh
piigex transcript session.jsonl -o shared.jsonl --map map.json --names-file people.txt
```

The file is UTF-8, with or without a byte order mark, and holds one full name per line.
Blank lines and lines starting with `#` are skipped, and Windows line endings are fine.
The names join any `--name` values, and both options can be repeated. A missing,
unreadable or non-UTF-8 file stops the run with exit status 2 before anything is written.
The message names the file and never shows its content.

Automatic finding sometimes takes a place, a product or a team name for a person, for
example "Hello Costa Rica!" or "Thanks Visual Studio!". Every later "Costa Rica" is then
redacted. `--keep "Costa Rica"` stops that name from becoming a person, and `--keep-file`
reads such names from a file in the same format as a names file. In Python, pass
`TranscriptRedactor(keep=["Costa Rica"])`; a single string counts as one entry.

- The keep list covers every automatic source: self-introductions in every supported language,
  greetings, sign-offs, honorifics, speaker labels, JSON name fields, git identity lines,
  names read from email addresses and names read from host names such as
  `Anas-MacBook-Pro`.
- An entry matches a whole name only. Case and accents do not matter, so
  `--keep "costa rica"` works too. `--keep "Costa Rica"` does not stop "Costa Rica Today"
  or "Ana Costa", and `--keep "Ana Costa"` does not stop "Ana de Costa".
- A one-word entry such as `--keep "Deniz"` stops "Deniz" only when it would be a person
  of its own. When "Deniz" is the first or last name of a person found with more words,
  that person keeps every form they had. A middle name has no such protection: with
  `--keep "Maria"`, a lone "Maria" stays in clear even when "Ana Maria Costa" is a
  person.
- A name you ask to redact always wins. When a name is given with `--name`, in a names
  file or by `--self` and is also kept, it is redacted as if it were not kept. The CLI
  then prints one warning with the number of such names, never the names. The Python
  API gives no warning.
- A kept name creates no person, so no account or git remote is linked to it. Its words
  still confirm names read from email addresses, as they do without the keep list.
- The keep list stops a name from becoming a person. It does not protect text. If "Ana
  Costa" is a real person in the same transcript, "Costa" in "Costa Rica" is still
  redacted as part of her name.

`result.report["kept"]` counts the names the keep list stopped. It is 0 without a keep
list and holds no names.

## The map and restore

With `--map FILE` (or `result.token_map` in Python) you get a JSON file like this:

```json
{
  "piigex_map": 1,
  "piigex_version": "1.0.0",
  "tokens": {
    "{{ES_DNI_1}}": {"kind": "es_dni", "value": "12345678Z"},
    "{{PERSON_1}}": {"kind": "person", "value": "Marta Núñez", "aliases": ["Marta", "Núñez"]},
    "{{USER_1}}": {"kind": "user", "value": "mnunez", "person": "{{PERSON_1}}"}
  },
  "warning": "Contains the original values. Keep it local."
}
```

Each token records the first form it was seen in. `restore` replaces every token in the
map with that value and works on any text, so you can restore a reply from an AI that
quotes the tokens. It also takes maps from `piigex scrub --map` and `TokenMap.to_map()`
(see [api.md](api.md#tokenmap)). Tokens that are not in the map are left alone and counted. A person
token restores to the full name, so "Marta" becomes "Marta Núñez"; a restored file is
not always identical to the original, which is still on disk anyway.

A USER entry for an account that matches a person has a `person` field that names the
person's token. It is only there when that token is in the map too. `restore` ignores
it, so `{{USER_1}}` above restores to `mnunez` and a path such as
`C:\Users\{{USER_1}}\projects` comes back as it was written.

If the input already contains strings shaped like tokens (for example a transcript that
was redacted before), their numbers are reserved: the first new person is
`{{PERSON_2}}` when `{{PERSON_1}}` is already in the text, and `restore` leaves the old
literal alone.

`piigex_version` is the version that wrote the map. Maps from 0.9.0 have no such key, and
`restore` reads them the same way. When the input was not plain UTF-8 the map also has a
`source_encoding` key (see [Encodings](#encodings)). `restore` ignores keys it does not
know. See [stability.md](stability.md) for what stays the same across 1.x.

Without `--map`, no map is written and piigex says on stderr that the output cannot be
restored.

## The leak audit and strict mode

After redacting, piigex runs the same matchers again over every output string. Any match
outside a token is an audit failure. This should never happen; a failure means a bug in
how the pieces were put together.

The audit can only find what piigex knows how to find. It reruns the same detectors and
the same list of registered names, so a name that no cue, identity line, `--name` or names
file registered passes it, and so does an identifier type piigex has no detector for. A
clean audit means every value piigex found is gone from the output. It does not mean the
transcript holds no personal data. Read a sample of the output before you share it, and
pass the names you know with `--name` or `--names-file`.

- The CLI is strict by default: on an audit failure it exits with status 1 and writes
  nothing, neither the output nor the map. `--no-strict` writes the output anyway and
  prints a warning.
- The Python API is not strict. Check `result.report["audit"]["failures"]`.

Audit warnings are never fatal. They count known names found in JSON keys or inside
opaque blobs, valid identifiers inside blobs, and common-word names or short accounts
that were deliberately left in place. `--report` prints the full report as JSON on
stderr. It holds counts and kinds only, never the values. `piigex_version` and
`stdnum_version` in the report say which versions of piigex and python-stdnum ran.

## Command-line reference

```
piigex transcript IN [-o OUT] [--map MAP] [--format auto|text|json|jsonl]
                     [--name "Full Name"]... [--names-file FILE]...
                     [--keep "Full Name"]... [--keep-file FILE]...
                     [--self] [--redact-remotes] [--no-secrets]
                     [--no-strict] [--report] [--regions ..] [--detectors ..]
                     [--exclude ..] [--prefer ..]
piigex restore IN --map MAP [-o OUT]
```

- `IN` can be `-` for stdin. Without `-o` the output goes to stdout.
- `--name` adds a person. Repeat it for more people.
- `--names-file FILE` adds every person listed in `FILE`, one full name per line. It can
  be repeated. See [Names you know and names to keep](#names-you-know-and-names-to-keep).
- `--keep "Full Name"` stops automatic finding from taking that whole name for a person.
  Repeat it for more names. `--keep-file FILE` reads such names from a file.
- `--self` also redacts this machine's identity: the git user name, the OS account name
  and the host name.
- `--redact-remotes` redacts every owner in git remote URLs. By default only owners that
  match a known person or account are redacted.
- `--no-secrets` turns the `secrets` detectors off.
- `--regions`, `--detectors`, `--exclude` and `--prefer` choose detectors as for
  `piigex scrub`. The `secrets` detectors are still added on top of `--regions` or
  `--detectors` unless you pass `--no-secrets`; use `--exclude` to drop single ones.
  An unknown name or code in any of them exits with status 2 before anything is read,
  and so does a region whose detectors are all opt-in, such as `--regions il`, or a
  selection that leaves no detector. `--regions secrets` is fine while the secrets
  detectors are on; with `--no-secrets` the two options conflict and the command
  exits with status 2.

Exit status: `0` on success, `1` when the strict audit fails, `2` for bad arguments,
unreadable input, malformed JSON in forced `--format json` mode, or a refused path.
`transcript` refuses when `OUT` or `MAP` is the same file as `IN`, `MAP` is the same
file as `OUT`, or a names file or keep file is `-` or the same file as `OUT` or `MAP`.
`restore` refuses when `OUT` is the same file as `IN` or `MAP`. A file that standard input
is redirected from counts as `IN`, and one that standard output is redirected to counts as
`OUT` when it is compared with `MAP`. Both commands also refuse to use a standard stream
that is closed. Output
and map are written to temporary files first and renamed into place only when both
were written, the map first. If the second rename fails, the first file gets its old
content back (or is removed if it did not exist), so a failed run never leaves half a
file, or an output next to a map from another run. If even that fails, the CLI names
the file that no longer matches and asks you to delete it. Output to stdout is written
only after the map; if that write fails, the map is put back as it was and the exit status
is `2`.

## Privacy notes

- The map contains the original values. Keep it on your machine and do not attach it to
  a bug report or share it with the AI you are asking.
- On POSIX systems the map file is created readable by you only.
- `--self` reads the git user name (`git config user.name`), the OS account name and
  the host name. It never reads your git email address: every email address in the
  transcript is already redacted by the email detector.
- Nothing is sent anywhere. piigex makes no network calls.

## Known limits

- An all-letter BIC (`DEUTDEFF`) is redacted only after `BIC`, `SWIFT`, `bank` or
  `IBAN` on the same line, or under a JSON key with one of those words. `swift` and
  `bank` also appear in coding prose, so `Swift PACKAGES and SETTINGS` redacts both
  words. The gate reads each value on its own: in
  `{"bic": "DEUTDEFF", "note": "pay to DEUTDEFF"}` the value under `bic` is redacted
  and the same code in `note` is not.
- Names need an anchor (see above). Pass people who are only mentioned with `--name`
  or a names file.
- A greeting is read at the start of a line or right after a speaker label of one to
  three words (`User: Hi Jo Park,`, `**Assistant:** Dear Ana Ruiz,`, `[10:42] Ana:
  Cześć Pani Kowalska,`, `Speaker 1: Hi Ion,`). It is not read after a label with no
  space after the colon (`User:Hi Ion,`), after a `> ` quote marker or a list bullet,
  after a WhatsApp-style `12/03/2026, 10:42 - Ana Ruiz:` prefix, or in the middle of a
  sentence (`Thanks, and hi Ion,`). Put the name on its own line or pass it with
  `--name`. A label holding `/`, `@`, `=` or another sign is no label here, but file
  and host names with a dot (`app.py:`, `workbox.local:`) can count as one.
- Greetings use first names and labels use full names, so in `Ana Ruiz: Hi Ion,` and
  `Ion Popescu: Hi Ana,` with each label seen once, only "Ion" and "Ana" register and
  the surnames stay in clear. In a plain-text log, a label seen at least twice, next to
  another label, registers in full. Labels inside JSON messages never register, so
  `Marta Núñez: Hi Ion,` in a JSON message leaves "Núñez" in clear however often it
  appears.
- Inflected later mentions are not found. After "Nazywam się Anna Kowalska", the forms
  "Kowalskiej" and the vocative "Anno" stay; after "Olen Aino Virtanen", so does
  "Virtasen". A greeting in the vocative works the other way round: "Dobrý den, pane
  Nováku," registers "Nováku", and a later "Novák" stays; "Cześć Pani Basiu," registers
  "Basiu", and a later "Basia" stays.
- A first name that is a common word in one of the first seven languages stays missed
  after an "I am" cue: "Jeg er Dag Hansen" registers nothing, because "dag" is Dutch for
  "day". After a greeting ("Hei Dag Hansen,") it is found.
- A surname spelled like a title, as in "Pan Jan Pan przyszedł", is redacted in the full
  name only. "Pan" alone stays, since it is also the title.
- A name made only of titles (`Mr`, `Dr`, `Frau`, `Domnul` and the other common titles)
  is never registered, and a title that leads a name ("Mr Popescu") is no alias on its
  own, so a later "Mr" stays. A person whose surname is "Herr" or "Frau", or whose given
  name is "Herr", is therefore not found from the title alone; pass them with `--name`.
  Names from `--name` and `--self` keep every alias. A title inside a longer name ("Dear
  Mr Rose,") still counts as part of that name. "Sig" is left off the list on purpose,
  since it is also a given name (Sigurd, Sigrid), so "Caro Sig. Popescu," still redacts
  "Sig".
- A few dotted titles after a greeting leave the surname in clear: `Dear Mx. Popescu,`,
  `Bonjour Mme. Popescu,` and `Dear Mr. Rose,`. Pass the name with `--name`.
- The Turkish titles written after the name, "Hanım" and "Bey", are not covered.
- The Nordic one-line sign-off "Mvh Ingrid" is not covered. The name has to be on the
  line after "Mvh".
- The bare Turkish "adım" right after a greeting with no punctuation ("Merhaba adım
  Ayşe") is not covered; "Merhaba, adım Ayşe" is.
- An account that only appears in Claude Code's encoded folder form
  (`C--Users-mnunez-repo`) and never in a real path is not registered, because the
  encoded form cannot tell where a name with a dash ends. The report has a note when
  this happens. `--self` or a path elsewhere in the file fixes it.
- A bare handle such as "account mnunez" in prose, with no path or prompt around it, is
  only redacted when the same account was seen in a path or prompt.
- Over-redaction is preferred to leaks: a name that is also used in code
  (`class Marta`) is replaced there too.
- Identity lines are read only in the shapes listed above. A lowercase introduction (`hi
  im marta núñez`), a reply line without an email (`On Mon, ... Ana Ruiz wrote:`), a single
  `count<TAB>Name` line, a one-word name and a CSV row with no email field register
  nothing. Neither does a CSV name column under an unlisted header (`Kontakt`, `nombre`),
  unless the row has exactly two fields.
- A list key that is not a header key is read only as a YAML list: a one-line
  `Attendees: Ana Ruiz, Ion Popescu` registers nothing, and neither does
  `{"contributors": ["Ana Ruiz"]}` in JSON.
- A display name that looks like a person but is a product or a sender
  (`Spotify Premium <premium@example.com>`, `Visit Barcelona <info@example.com>`) is
  registered and redacted. Use `--keep` to leave it.
- Scripts without letter case (Chinese, Japanese, Korean, Arabic, Hebrew, Thai) are not
  read on identity lines, since a name is found by its capital letters.
- Names written with HTML entities, byte escapes or a soft hyphen inside
  (`N&uacute;&ntilde;ez`) are not found.
- A name written with `\uXXXX` escapes in a JSON string inside a JSON value is not read
  from that identity line: `Ay\u015fe Y\u0131lmaz <ay@example.com>` in a tool
  output that is itself a JSON document registers nothing. The name is still redacted
  when another line names the person.
- A person found from an email address (`jose.gomez@example.com`) is also matched in
  every other spelling of its words seen in the text, even where that spelling belongs to
  someone else. After `José Ruiz wrote.` and `Jose Gomez <jose.gomez@example.com>`, the
  first line becomes `{{PERSON_1}} Ruiz wrote.`: "José" gets Jose Gomez's token, and
  "Ruiz", which has no anchor, stays in clear as before. Nothing redacted before is left
  in clear; only the token is shared.
- Other spellings of a name found from an email address are capped to keep large
  transcripts fast: at most 8 per word, and at most 64 in one transcript. Past that cap, a
  person from a later email is matched only in the spelling the name was found in and its
  plain ASCII form, so `Nuñez` after `Marta Núñez <marta.nunez@example.com>` can stay in
  clear, as it did before.
- Some identity lines name a place or a list instead of a person: a block of tab-separated
  counts such as `12<TAB>San Francisco` then `9<TAB>New York`, a two-field CSV row with a
  place and an email, or a mailing list with a person-like display name. These are
  redacted; use `--keep` to leave them.
- A person whose surname is on the team or placeholder lists (a "Site", a "Board", a
  "Bar"), or who is called John Doe, is not found from an identity line. Pass the name with
  `--name`.
- ALL CAPS display names (`ANA RUIZ <ar@example.com>`) are read only in `git blame` and
  `git shortlog` output.
- `Ruiz, Ana María` as a header value splits at the comma and registers "Ana María", and
  "Ruiz" stays unless it belongs to a known person. In a mail header or a quoted field it
  is not turned around either, since two words follow the comma. Pass such a name with
  `--name`.
- A JSON object that holds a display name but no email key is not read.
- A phrase in front of a name and its email (`Sent by`, `Approved by`, `Forwarded from`,
  `Reach out to`, `Talk to`) stops the reading, so these lines register nothing. Pass the
  name with `--name`.
- An email written with a full-width at sign (`＠`) is redacted, but the name before it is
  not read as an identity line.
- `restore` under a Windows-1252 map takes a UTF-8 reply as UTF-8 only when it has a
  character Windows-1252 text almost never produces: one written with a C2 or C3 lead
  byte (such as "é" or "¿") or any 3- or 4-byte character. A UTF-8 reply whose only
  non-ASCII characters have lead bytes C4 to DF (such as "ő", "ł" or Cyrillic) is read
  as Windows-1252. Its own bytes come back unchanged, but restored values are written
  in Windows-1252, so the result mixes encodings. Convert such a reply to Windows-1252
  first, or redact UTF-8 input.
- `restore` works on text. Restoring a value that contains quotes or backslashes into a
  JSON file can make the JSON invalid.
- In a generic message list, only the `text` of `text`, `input_text` and `output_text`
  blocks and bare strings directly under `content` are read as conversation. Some other
  chat shapes are read as machine text, so a self-introduction in them registers nothing:
  LangChain `type`/`data` dumps (they have no `role`), Gemini `parts`, an Anthropic
  top-level `system` field, OpenAI Assistants `{"type": "text", "text": {"value": ...}}`
  objects, and image and file blocks. Identifiers and known names in them are still
  redacted. Pass people named there with `--name`.
