# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.2.0] - 2026-12-22

### Added

- `secrets_vendor_token` finds API tokens with a distinctive prefix from Hugging Face, npm,
  PyPI, Groq, xAI, Perplexity, Replicate, SendGrid, Vault, DigitalOcean, Databricks, Docker,
  Shopify, Linear, Notion, Supabase, Tailscale, age, Google OAuth and Telegram.
- `secrets_cli_password` finds passwords given as command-line arguments: `--password x`,
  `--token x`, `--account-key x`, `curl -u user:x`, `mysql -px`, `sshpass -p x`,
  `docker login -p x`, `twine upload -p x` and similar. It also finds the quoted password in
  SQL statements (`CREATE` and `ALTER USER`, `ROLE`, `LOGIN` and `GROUP`,
  `GRANT ... IDENTIFIED BY`, `SET PASSWORD FOR`) and the string given to PowerShell's
  `ConvertTo-SecureString`. Only the secret is redacted. Both new detectors are opt-in, in
  `presets.SECRET_DETECTORS`, and on in `piigex transcript`.
- `intl_credit_card` finds JCB, Diners Club (14 digits), UnionPay (16 to 19 digits), 19-digit
  Visa, and some Maestro, RuPay, Elo and Troy ranges.
- `intl_email` finds addresses in non-Latin scripts (`иван@пример.рф`, `user@例え.jp`).

### Changed

- `secrets_assignment` and `is_secret_key` also accept passphrase, encryption key, signing
  key, account key and contraseña. `secrets_url_credentials` also redacts a long token used
  as the only user (`https://<token>@github.com/`).
- Match spans grow for emails with `'` or `&` in the local part, for IPv6 addresses that end
  in dotted IPv4, and for a credential whose value holds another credential key, so their
  tokens and hash digests change. Six pairs of hex digits followed by `:` and an IPv4
  address (`00:1a:2b:3c:4d:5e:10.0.0.1`) are read as one IPv6 address.
- A 14-digit number that is both a card and a SIRET or a Polish REGON follows the context
  keyword before it. Without one, the SIRET label stays, and a REGON that also passes as a
  Diners Club number is now labelled `CREDIT_CARD`.
- With `stable_tokens=True` or `scrub --map`, counter tokens skip the numbers of token
  literals already in the input. Input without such literals is numbered as before.
- Text in non-Latin scripts is scanned about 20 to 40% slower and mixed text about 5% slower,
  because words in those scripts can now start an email address.
- A few digits right after a spaced card number, such as a 6-digit code, may now be redacted
  when they form a valid number together with the card's last groups. Text made
  almost only of spaced card numbers takes about 2.5 times as long to scan as in 1.1.0, and
  about 5 times when one number such as `4242 4242 4242 4242` repeats.
- With the secrets detectors on, as in `piigex transcript`, scanning code and docs takes about
  1.4 times as long as in 1.1.0, and text made mostly of shell commands about 3 times.

### Fixed

- `::ffff:203.0.113.77` left the last three octets in clear.
- `sean.o'brien@example.com` left `sean.o'` in clear.
- A card number no longer hides part of another value that starts at one of its groups. Lists
  of Aadhaar numbers, one per line, left digits in clear in about one list in seven, and a
  second card or an email right after the first number could be cut too. Both values are now
  redacted. The card keeps its own token, and in a list with one value per line each line
  gets its own label.
- `token=password: hunter22` left `hunter22` in clear.
- The GitHub App installation tokens introduced in 2026 (`ghs_<app id>_<JWT>`), GitLab
  routable and other documented tokens, Slack `xoxc-`, `xoxd-`, `xoxe` and `xapp-` tokens,
  Stripe `whsec_` secrets and Anthropic `ort` and `sid` tokens were left in clear, in whole
  or in part, when written without a credential key before them.
- `Scrubber.clean`, `clean_json` and `piigex scrub --map` no longer give a value the same
  token as a literal such as `{{ES_DNI_1}}` already in the input, which `restore` then
  replaced too.
- `piigex transcript` no longer crashes on a token literal with more than 4300 digits.
- `piigex transcript` and `piigex restore` refuse to write over the file standard input is
  redirected from. `transcript` refuses a `--map` that is the file standard output goes to,
  and `restore` refuses to send standard output to its map.
- When standard output fails, `piigex transcript` puts the map back as it was instead of
  leaving a new one behind.
- `scrub`, `scan`, `transcript` and `restore` exit with status 2 and one clear message when
  standard input or output is closed, or when writing to standard output fails.
- `piigex restore` reports a map that is nested too deeply instead of a traceback.

## [1.1.0] - 2026-12-15

### Changed

- When a raw-text floor match overlaps a folded match and extends across leading,
  trailing, or bridging removed format characters (such as U+200B or soft hyphens), the
  folded match span is widened to cover those boundary characters instead of emitting a
  separate fragment match for the removed character alone. For example,
  `postgres://admin:s3cr3t\u200b@db.internal:5432/prod` now produces a single
  `secrets_url_credentials` match and token rather than two adjacent tokens. This changes
  a match span.

### Fixed

- `value_group` detectors (such as `secrets_assignment`) now scan the folded view with a
  raw-text floor pass, matching main-scan detectors, so credentials with foldable
  characters in the key, operator, quotes, or surrounding spaces (for example
  `DB_PASS\u200bWORD=hunter22` or `DB_PASSWORD\uff1dhunter22`) are redacted.
- The author email in the package metadata is now davidsrnfire@gmail.com.

## [1.0.0] - 2026-12-12

First stable release. [docs/stability.md](docs/stability.md) says what every 1.x
release keeps: the public API, detector and token names, the map format, and the CLI
commands, flags and exit codes.

### Added

- **Stability policy.** [docs/stability.md](docs/stability.md) says what stays the same
  across 1.x: the public API, detector and token names, the token format, the map format
  from 0.9.0, and the documented CLI flags and report keys. It also lists what may change
  in a minor release, the deprecation rule and the supported Python versions. Python 3.10
  reached its end of life in October 2026 and is still supported in 1.0.
- **`piigex --version`** prints the piigex and python-stdnum versions, for example
  `piigex 1.0.0 (python-stdnum 2.2)`.
- **Versions in maps and reports.** Maps from `scrub --map`, `TokenMap.to_map()` and the
  transcript redactor now hold `piigex_version`. The transcript report holds
  `piigex_version` and `stdnum_version`. The new field does not change which token a
  value gets. `restore` reads maps with or without it, including maps written by 0.9.0,
  and ignores fields it does not know.
- **A file argument for `scrub` and `scan`.** `piigex scrub IN` and `piigex scan IN`
  read the file instead of standard input; `-` or no argument still reads standard
  input. In Windows PowerShell 5, which has no `<` and re-encodes piped text as ASCII,
  this is the way to pass a file without losing accents. `scrub` refuses `-o` or
  `--map` when it is the input, as `transcript` does.

### Changed

- With `validate=False`, `secrets_assignment` no longer redacts the code around the
  strings of an expression value (`os.getenv(` in `password = os.getenv("PW")`); the
  strings themselves are judged as described under Fixed.
- The python-stdnum requirement is now `>=2.2,<3`, so a future python-stdnum 3 with
  breaking changes is not installed by accident.
- Python 3.14 is supported and listed in the classifiers.
- CI runs the tests on Ubuntu, macOS and Windows with Python 3.10 to 3.14, plus one run
  with the oldest supported python-stdnum (2.2). Lint, format check and mypy run once
  with pinned versions, and the coverage report is kept as an XML artifact. A release
  runs the same CI, checks that the tag matches the version in pyproject.toml, and
  installs the built wheel in a fresh environment for a scrub, transcript and restore
  round trip before it publishes.
- The pseudonym note in docs/api.md now matches the stability policy. A `Hash` digest
  stays the same across 1.x for the same matched text and digest form on the same
  Python minor version, instead of being tied to one piigex version.

- Selection errors are tidier. Spellings that differ only in case are listed once,
  using the first spelling given. A selection with several problems, such as an
  unknown region next to an opt-in-only region, reports them all in one message,
  unknown names first. The CLI message for unknown detectors now names its flag,
  `--detectors`. A `min_feasibility` that is not a string raises a `TypeError`.
- `scrub` and `scan` decode their input as `transcript` does: UTF-16 and UTF-32 by
  byte order mark, then UTF-8, then the Windows-1252 scoring. A file that reads as
  Windows-1252 is read that way, so accented names match, with the note "input read
  as Windows-1252", and `scrub` writes it back as Windows-1252 with the same bytes.
  `scrub` writes UTF-16 and UTF-32 back in the same encoding, and `scrub --map`
  records `source_encoding` for any input that is not plain UTF-8, so `restore`
  gives back the original bytes. Plain UTF-8 input gives the same output as before.
- `scrub` keeps a UTF-8 byte order mark in its output instead of dropping it. `scan`
  offsets still count from after the mark.
- `scrub --json` and `scan --json` also take UTF-16 or UTF-32 with a byte order mark.
  The output of `scrub --json` is still UTF-8 without a mark.
- Read and write errors name the path. A path that is a directory, or an output or
  map whose directory does not exist, exits with status 2 before anything is read or
  written, with messages such as `piigex: cannot write OUT: no such directory;
  nothing written` and `piigex: cannot read map MAP: No such file or directory`, for
  `scrub`, `scan`, `transcript` and `restore`. On Windows a directory used to give a
  bare "Permission denied".
- `--detectors ,` (a list made only of empty entries) now exits with status 2 and
  `piigex: no detectors selected` for `scrub`, `scan` and `transcript` instead of
  running the default set. `--detectors ""` still counts as not given.
- File modes on POSIX. An output that is replaced keeps its mode instead of taking
  the umask, and a rollback puts the previous file back with its previous mode
  instead of 0600.
- `intl_email` no longer matches `git@` remotes on github.com, gitlab.com, bitbucket.org,
  codeberg.org and ssh.dev.azure.com. In `git@github.com:northwind-books/payments.git`
  and `ssh://git@github.com/owner/repo` the match was `git@github.com`, so a remote
  became `{{EMAIL}}:northwind-books/payments.git` in `piigex scrub` and in transcripts.
  These remotes now stay as they are. This changes a match span. A self-hosted forge
  (`git@git.example.com:ana/repo.git`) is still an email, because its host can name a
  company or a person, and so are `git@github.com` in prose, `Git@` and `agit@`. In a
  transcript the owner of a forge remote is then handled like the owner of an `https://`
  remote: it is redacted when it matches a known account or person, or with
  `--redact-remotes`.
- Transcripts: an account that matches a person keeps its own `{{USER_n}}` token. Before,
  `mnunez` for Marta Núñez took her `{{PERSON_1}}` token, so `restore` turned
  `C:\Users\{{PERSON_1}}\projects` into `C:\Users\Marta Núñez\projects`, in the output,
  in a Claude Code folder name and in a reply that quotes the path. The path now becomes
  `C:\Users\{{USER_1}}\projects` and restores as it was written. Inside a path, prompt
  or folder name the account also wins over a person's name at the same place, so
  `C:\Users\marta\` gives `{{USER_1}}` too. The map links the account to the person:
  its USER entry has `"person": "{{PERSON_1}}"` when that token is in the map, and
  `restore` ignores the field. No redacted span gets shorter. A span can get longer when
  an account holds a person's name: `C:\Users\marta.nunez2\x` and `/home/m.nunez/x`
  now become one `{{USER_1}}` where the person token covered only part of the folder
  name and the rest stayed in clear.

### Fixed

- **Secrets in typed code.** `secrets_assignment` left a secret in clear when the
  assignment had a type annotation or the value was an expression, as in
  `f(password: str="hunter22")`, `password: SecretStr = SecretStr("hunter22")`,
  `password: List[str] = ['hunter22']` and
  `api_key: str = os.environ["X"] or "sk_live_abc123def456"`. Each quoted string in an
  expression value (calls, subscripts, lists, dicts, groups, and strings joined by `or`,
  `and`, `??`, `||`, `+` or a ternary) is judged as if it stood alone after the key.
  Strings with a `b`, `r`, `u` or `f` prefix are read too. The code around the strings,
  types from the existing list, call names, dict keys, subscript keys and the first
  argument of a lookup call (`os.getenv("PW")`, `config.get("api_key")`, `input(...)`)
  stay as written. `key: T=value` without spaces reads like `key: T = value` when a quote
  follows `=`, and inside an argument list when a letter or an opening bracket does. A
  value whose bracket or quote is still open at the end of the line is redacted whole.
  - Accepted over-redaction: a string passed by keyword is judged, so
    `password = Field(..., description="Your password")` loses `Your password`.
  - Accepted leak: strings on the lines after an open bracket are not read, so
    `default="hunter22"` on the line after `Field(` stays.
  - A plain word at the start of the value (not followed by `(`, or by `[` holding a
    quoted string) keeps the redaction it had before, whatever operator follows, so
    `password = PREFIX + "hunter22"` redacts `PREFIX` too. No value that 0.9.0 redacted
    is left in clear.
  - When a line turns into prose after part of an expression, the strings read up to
    that point are still judged. Prose that starts before any operator or string
    keeps the earlier output. The value stops where the prose starts, so a credential
    key later on the line is read on its own.
  - A mismatched closing bracket, or a bracket still open at the 4096-character limit,
    redacts the value from its start to the end of the line or the limit.
  - Accepted limits: a `;` ends the value even inside an open bracket, and a string
    longer than 4096 characters is not judged.
  - The engine's crash fallback for a `value_group` hook skips empty groups; when only
    empty groups took part, it redacts from there to the end of the line.
- **Chat JSON with content blocks.** In a generic message list, a `user`, `human` or
  `assistant` message whose `content` is a list of blocks was read as machine text, so
  "My name is Ana Ruiz." in a `text` block registered nothing and the name stayed in
  clear. The `text` of `text`, `input_text` and `output_text` blocks and bare strings in
  the list are now conversation, the shape the OpenAI and Anthropic message APIs use.
  Injected tags such as `<system-reminder>` are checked block by block, as for Claude
  Code. Tool results, images and messages from other roles (`system`, `tool`) stay
  machine.
- **zsh prompts outside the home directory.** A prompt was read only when the folder
  after the host started with `~` or `/`, so the default macOS zsh prompt in any other
  folder (`ana@Anas-MacBook-Pro project % git status`) left the account and host name in
  clear. A prompt at the start of a line of the form `user@host folder %` or
  `user@host folder $`, where the folder is one word, now registers both. An email
  address followed by words is still not a prompt, since its host holds a dot.

- Transcripts: a title on its own is no longer registered as a person. `Dear Mr.
  Popescu,` in a JSON message or an unlabelled text line registered "Mr", so every
  later "Mr" became a token. A name found from titles alone (`Mr`, `Mrs`, `Ms`, `Mx`,
  `Dr`, `Prof`, `Sir`, `Madam`, `Herr`, `Frau`, `Sr`, `Sra`, `Srta`, `Mme`, `Mlle`,
  `Dott`, `Dl`, `Dna`, `Dhr`, `Mevr`, `Domnul`, `Doamna`) is now skipped, and a title
  that leads a longer name (`Dear Mr Popescu,`) is no alias of its own. Titles that are
  also names are not on the list: `Pan`, `Pani`, `Sayın`, `Dona` and `Doña` in some
  language, and `Sig`, a given name (Sigurd, Sigrid), so `Caro Sig. Popescu,` still
  redacts "Sig". Names from `--name` and `--self` are exempt: they register even when
  they are only a title, and keep every alias they had. Known limits: a person called
  "Herr" or "Frau" as a surname, or "Herr" as a given name, is not found from the
  title alone, so pass them with `--name`; `Dear Mx. Popescu,`, `Bonjour Mme.
  Popescu,` and `Dear Mr. Rose,` still leave the surname in clear.
- Transcripts: a Polish or Czech greeting with a title and one surname (`Cześć Pani
  Kowalska,`, `Dzień dobry, Panie Nowak,`, `Ahoj Paní Nováková,`, `Dobrý den, pane
  Novák,`) left the surname in clear. The surname now registers, the title stays
  outside the token, and later mentions of the surname are redacted. A listed role after
  the title (`Szanowny Panie Dyrektorze,`, `Szanowna Pani Senator,`, `Vážený pane
  doktore,`), the cities Warszawa, Kraków, Praha and Brno, or a common word registers nothing;
  other place names register as a surname.
  Known limit: a vocative registers as written, so after `pane Nováku` a later "Novák"
  stays in clear, and after `Pani Basiu` a later "Basia" does.
- Transcripts: a greeting after a speaker label on the same line was not read, so
  `User: Dear Ion Popescu,`, `User: Hi Ion,`, `**Assistant:** Dear Ana Ruiz,` and
  `[10:42] Ana: Cześć Pani Kowalska,` left the name in clear in a pasted text chat. The
  greeting readers now also run right after a label of one to three words, with an
  optional `[10:42]` timestamp and a bold `**Name:**` form. The last word may be one to
  three digits (`Speaker 1:`). A label that holds any other character (`key=value:`,
  an email address, `> User:`, `- name:`) is no label here, and the rules after the
  label are the same as at line start. File and host names with a dot (`app.py:`)
  can count as a label. The assistant names Perplexity, Cursor and Qwen are now role
  labels: `Hi Qwen,` registered "Qwen" before, so every `Qwen:` label became a token,
  and now it registers nothing. Siri, Alexa, Bard and other assistant names that
  people also have are still read as names. Known limits: `User:Hi Ion,` with no
  space after the colon, quote markers, list bullets and WhatsApp-style prefixes are
  not read. A full-name label (`Ana Ruiz:`) seen once in a text log, or found in a
  JSON message at all, leaves the surname in clear when only a first-name greeting
  (`Hi Ana,`) names her.
- Transcripts: an accented name next to its own ASCII email stayed partly in clear.
  `Ayşe Yılmaz <ayse.yilmaz@example.com>` became `Ayşe {{PERSON_1}} <{{EMAIL_1}}>`, and a
  later "Ayşe" or "José" was not redacted, because the person was spelled from the
  email's local part. The person now takes its spelling from the text: from the first
  name found with the same two words, or else the spelling seen most often for each
  word. When that name, or the most frequent spelling, is ASCII, the email's spelling is
  kept, as before. The ASCII spelling stays a variant, and other spellings (`Núñez` and
  `Nuñez`) are variants too. The map and `restore` give `Ayşe Yılmaz`. An all-caps name
  (`AYŞE YILMAZ <ayse.yilmaz@example.com>`) takes a mixed-case spelling seen elsewhere,
  or is title-cased, the Turkish way when the name holds a Turkish letter.
- Transcripts: a shortlog or identity line inside a JSON string inside a JSON value was
  not read. Codex writes some tool outputs as a JSON document in the `output` string, so
  `17\tAna Ruiz <ar@example.com>\n` kept its tabs and line breaks as escapes and the
  names stayed in clear. A string literal whose text holds a `\n` or `\t` escape is now
  read as lines, including a literal cut short with no closing quote. The same applies
  to such a string in code, so `print("17\tAli Demir <ali@example.com>\n")` registers
  the name.
- Transcripts: header lists and copy targets at a CRLF line end were not read.
  `Attendees:` followed by `- Will Hartley` lines, a YAML `- name:` list and
  `sftp mnunez@workbox` or `rsync -a src/ mnunez@workbox` at the end of a line stayed in
  clear in a file with Windows line ends, while the LF copy was redacted. Both now read
  the same.
- Transcripts: the short name of a known host stayed in clear. Once
  `build-07.example.internal` was found, `build-07` in a syslog line was not redacted.
  The first label of a dotted host now gets the same token when it holds a digit and a
  letter. A word label such as `printer` in `printer.lan`, or a year in `2024.lan`, is
  not added, so the word stays in prose. For the `--self` host the first label always
  counts: with `workbox.example.com` or `workbox.local`, a bare `workbox` is redacted
  too.

- **UTF-16 input to `scrub` and `scan`.** A file written by Windows PowerShell 5 `>`
  or `Out-File` (UTF-16 with a byte order mark) was read as UTF-8, so nothing was
  redacted and `scan` returned `[]`, with exit status 0. UTF-16 and UTF-32 with a byte
  order mark are now read and written back as such. Input without a UTF-16 or UTF-32
  mark where more than half of the bytes at one position in every 2 or every 4 are
  NUL (UTF-16 or UTF-32 without a mark, ASCII-only text included, also after a UTF-8
  mark) now exits with status 2 instead of passing through unredacted. Input shorter
  than 8 bytes is not checked.
- **Two byte order marks.** A transcript that starts with two U+FEFF, as Windows
  PowerShell 5 writes when it pipes UTF-8, lost its first JSONL line to the text
  reader. A name in that line stayed in clear and a session UUID was cut into tokens,
  while the audit reported no failure. A leading run of byte order marks now counts as
  one mark, is kept in the output and is skipped before parsing.
- **Paths that differ only in case.** On macOS and other case-insensitive file systems
  outside Windows, `-o out.json --map OUT.json` wrote the map and the output to one
  file when neither existed yet. Such paths are now refused as the same file. In a
  case-sensitive directory they are still two files.

## [0.9.0] - 2026-12-10

### Added

- **Transcript redaction.** `TranscriptRedactor`, `TranscriptResult` and `restore`
  in the top-level package, and the `piigex transcript` and `piigex restore` CLI
  subcommands. They redact Claude Code and Codex JSONL sessions, ChatGPT and
  Claude.ai exports, generic message lists and plain-text or markdown chat logs on
  the local machine, and keep roles and file structure unchanged. A person keeps one
  `{{PERSON_n}}` token across the whole file in every written form. OS accounts and
  host names in paths, prompts and Claude Code folder names become `{{USER_n}}` and
  `{{HOST_n}}`. The default detectors and the `secrets` detectors (on by default
  here) use numbered tokens from one shared map. Names come from anchors
  (self-introductions in fifteen languages, greetings, sign-offs, honorifics, speaker
  labels, git author lines, name fields, `--name`, `--self`), not from a model.
  - JSON is spliced in place: only changed string values are rewritten, and the
    output is parsed and compared with the input before it is written. UUIDs,
    timestamps and base64 blobs are left byte-identical. A value under a
    credential key (`password`, `api_key`) is replaced as a whole, and 6+ digit
    JSON integers are scanned like strings.
  - Token-shaped strings already in the input reserve their numbers, so new tokens
    never collide with them and `restore` leaves them alone.
  - The map file (`--map`) records the first raw form of each value and the
    canonical name and aliases of each person. `restore` works on any text, such as
    an AI reply, and counts tokens it does not know.
  - A leak audit re-runs every matcher on the output. The CLI is strict by default:
    an audit failure exits 1 and writes nothing. Warnings (names in JSON keys or in
    blobs, common-word names left in place) are counted in the report, which holds
    counts and kinds but never values.
  - `--self` reads the git user name, OS account and host name. It never reads the
    git email address.
  - Output and map files are written atomically, and only when both could be
    written. If the second rename fails, the first file is put back as it was. CRLF line endings and the byte order mark are kept. UTF-16 and
    UTF-32 are read when they start with a byte order mark. A file that is mostly
    invalid UTF-8 and valid Windows-1252 is read and written back as Windows-1252.
    In a mixed file the stray bytes are kept unchanged, and the audit fails closed
    (`stray_bytes`) when a name or identifier touches them. A Windows-1252 file
    that also holds valid UTF-8 characters fails the same way when a name or
    identifier touches one of them in a UTF-8 reading. Input with NUL
    characters is refused. For any input that is not plain UTF-8 the map records
    `source_encoding`, and `piigex restore` writes the reply back in that encoding.
    A reply that is clearly in another encoding is detected instead, with a note,
    and a restored value that Windows-1252 cannot hold makes the output UTF-8.
    The transcript code loads on first use, so `import piigex` is not slower.
  - Cue packs for Polish, Czech, Swedish, Danish, Norwegian, Finnish, Romanian and
    Turkish add self-introductions, "I am" forms (not for Turkish), greetings,
    sign-offs and, for Polish, Czech, Romanian and Turkish, honorifics. Each pack
    has its own weekdays, months, nationalities, addressees, polite pronouns and
    about 300 common words. These apply only to the pack's own cues and to people
    found only through them, so the first seven languages give the same candidates
    as before; a committed corpus test checks this. Spellings without diacritics
    and the Romanian cedilla letters are matched, and a Turkish case ending after
    an apostrophe is cut ("Yılmaz'dır"). Inflected later mentions ("Kowalskiej")
    are not found; `docs/transcript.md` lists the known limits.
  - The Turkish suffix cut also applies after the first seven languages' cues, so
    "my name is Ayşe Yılmaz'dır" registers "Ayşe Yılmaz" and a later "Yılmaz" is
    redacted. The cut name is kept only when it passes the same checks as the
    uncut one, and every form of the uncut name stays redacted, so the change only
    adds redaction; a corpus test with suffixed names checks this. Possessives and
    names such as "O'Brien" stay as before.
  - The words for "user" and "assistant" in the fifteen languages ("Użytkownik:",
    "Kullanıcı:", "Asistent:") count as role labels in plain-text logs and never
    register as people.
  - After a greeting, sign-off or honorific, a known given name that is also a common
    word (Ali, Can, Dag, Mark) registers when a surname that is not a common word
    follows ("Mr Ali Demir", "Sayın Ali Demir"). The first name gets no alias of its
    own. Other common first words do not count, so "Hello Docker Desktop!" and
    "Hallo Ihr Lieben!" register nothing.
  - The name after a Polish, Czech, Romanian or Turkish title ends at a title of any
    language that starts a new name ("Pan Jan Nowak Domnul Ion Popescu"). A title
    with no name after it is read as a surname ("Pan Jan Pan przyszedł"). Titles
    such as "Sr." and "Dl." count only with their dot. The name read up to the same
    language's next title is kept as well, so the split never redacts less.
  - See `docs/transcript.md` and `examples/transcript_redact.py`.
- `Scrubber(prefer=[...])` and `--prefer` on the CLI. Each entry is a region
  code or a detector name, in priority order. It only breaks ties between
  candidates of the same length, so `Scrubber(prefer=["us"])` labels
  `1234567893` as `us_npi` instead of `bg_pnf`. It never enables a detector
  and never lets a shorter match win. Entries are case-insensitive, a single
  string counts as one entry, unknown entries are ignored, and the default
  `None` keeps the alphabetical tie-break.
- **Secrets region** (`secrets`) with twelve opt-in detectors, all hand-rolled,
  `feasibility="high"` and `default_enabled=False`. The default `Scrubber()` is
  unchanged. They target credentials pasted into AI chat transcripts, logs and
  env dumps:
  - Prefix-shaped keys: `secrets_aws_access_key`, `secrets_github_token`,
    `secrets_gitlab_token`, `secrets_slack_token` (including Slack webhook
    URLs), `secrets_stripe_key` (secret and restricted keys only; publishable
    `pk_` keys are public), `secrets_anthropic_key`, `secrets_openai_key` and
    `secrets_google_api_key`. OpenAI keys exclude `sk-ant-` and must contain a
    digit, which keeps kebab-case words like `sk-some-long-name` out.
  - `secrets_jwt`: three base64url segments. The header must decode to a JSON
    object with an `alg` key.
  - `secrets_private_key`: a PEM `PRIVATE KEY` block or a PGP `PRIVATE KEY
    BLOCK` whose BEGIN and END labels match. Literal `\n` escapes from undecoded
    JSON are accepted. The body stops at a nested BEGIN line so a truncated
    block cannot swallow the next one. A block cut off before its END line
    still matches: the BEGIN line plus the base64 lines after it, when they hold
    at least 64 base64 characters.
  - `secrets_url_credentials`: replaces only `user:password` in
    `scheme://user:password@host`, so the scheme and host stay readable. The
    user may be empty (`redis://:pw@host`), and the password runs to the last
    `@` before the path, so an unencoded `@` in it is still covered.
  - `secrets_assignment`: `KEY=value`, `KEY: value`, `"key": "value"`,
    `'key' => 'value'` and `key := "value"` where a word of the key is
    password, passwd, pwd, pass, secret, token, api key, access key, private
    key, auth, authorization, credential or pin. Words are split on `_`, `-`,
    `.` and camelCase, so `DB_PASS`, `redisPass` and `card_pin` match while
    `passport`, `secretary`, `spinner` and `max_tokens` do not. A key whose
    last word is a qualifier (count, limit, length, size, max, min, type,
    kind, usage, used, expiry, expires, ttl, url) is skipped, so
    `token_count: 4096` stays. Only the value is replaced, so
    `DB_PASSWORD=hunter22` becomes `DB_PASSWORD={{SECRETS_ASSIGNMENT}}`. A
    quoted value runs to its closing quote, spaces included, or to the end of
    the line when the quote is never closed. Values need 4 to 4096
    characters; keys may be up to about 256 characters.
  - URL credentials and assignments reject placeholders (`***`, `xxxx`,
    `<password>`, `${VAR}`, `$VAR`, `%VAR%`, `null`, `changeme`, an existing
    `{{TOKEN}}`, a single repeated character). Assignments in text also skip
    values that are plainly code: a call such as `get_password()` or
    `os.getenv("X")`, an index such as `os.environ["X"]` or
    `request.json[key]`, or a config path such as `process.env.X` or
    `config.password`. Anything else is redacted, so `Summer(2024)!` and
    `Ab3[k2]Lm9q` count as passwords.
  - With `secrets_assignment` on, `clean_json` and `scan_json` treat a value
    under a credential-named dict key as a secret as a whole. Every string is
    redacted except pure placeholders (`${...}`, `{{...}}`, `<...>`,
    `%(...)s`, `$VAR`, empty strings, `***` or `xxx` masks and words such as
    `changeme`); the code rule above does not apply there. Lists and tuples
    under such a key are redacted element by element, and an integer with 4
    or more digits becomes the token string, so `{"pin": 1234}` turns into
    `{"pin": "{{SECRETS_ASSIGNMENT}}"}`.
  - `piigex.presets.SECRET_DETECTORS` lists every secrets detector:
    `Scrubber(detectors=list(SECRET_DETECTORS))`. `piigex.presets.is_secret_key()`
    is the key rule used for JSON, for callers that need the same test.
- `Detector.value_group`: an optional named group in the detector pattern. When
  set, the match span, value and validator input come from that group, so a
  detector can redact part of what it matches. These detectors run in a second
  pass after the main scan, so PII inside the key text or inside a rejected
  value is still found, and a rejected value is searched again for a nested
  assignment. The main-scan match keeps its label on an overlap unless the
  value covers it with room to spare or `prefer` breaks an identical-span tie.
  When the main match keeps its label, the rest of the value is still replaced,
  so no character of it stays visible. `Scrubber` raises `ValueError` if the
  group is missing.
- `Detector.key_aware`, `Detector.match_key()` and `Detector.validate_keyed()`:
  hooks that let a detector claim JSON values by their dict key. The engine
  finds the key-aware detector through the class variable, not by name.
- **UK region** with four Tier-1 detectors, all default-on with `feasibility="high"`:
  - `gb_nhs`: NHS Number. Uses `stdnum.gb.nhs`. Weighted mod-11 checksum:
    weights (10, 9, 8, 7, 6, 5, 4, 3, 2) over the first 9 digits; check digit
    is `11 - (sum % 11)`, with 11 invalid and 10 mapping to 0. The 10-digit
    pattern is shared with `gb_utr`, `bg_pnf`, and `us_npi`; on a tie the
    alphabetical winner is `bg_pnf`, but the value is always scrubbed.
  - `gb_nino`: National Insurance Number. Hand-rolled; `stdnum.gb.nino` does not
    exist. No checksum; validation is structural. Letter exclusions are encoded
    in the character classes: the first letter excludes D, F, I, Q, U, V; the
    second also excludes O. Reserved prefixes BG, GB, KN, NK, NT, TN, and ZZ
    are rejected by the validator after the pattern matches. Accepts compact
    (`AB123456A`) and spaced (`AB 12 34 56 A`) forms; `normalize` returns the
    compact 9-character form.
  - `gb_utr`: HMRC Unique Taxpayer Reference. Uses `stdnum.gb.utr`. Mod-11 check
    digit at position 0 with weights (6, 7, 8, 9, 10, 5, 4, 3, 2) over digits
    1-9; the result maps via `'21987654321'[sum % 11]`. Shares the 10-digit
    pattern with `gb_nhs`, `bg_pnf`, and `us_npi`; alphabetical tie-break
    applies.
  - `gb_vat`: VAT Registration Number. Uses `stdnum.gb.vat`. Four forms: standard
    `GB` + 9 digits with mod-97 checksum, branch `GB` + 12 digits, government
    department `GBGD000`-`GBGD499`, and health authority `GBHA500`-`GBHA999`.
    The `GB` prefix is required in the pattern to prevent the 9-digit compact
    form colliding with `fr_siren` and `us_rtn`.
- `scripts/gen_coverage.py` now recognizes `gb` as United Kingdom.
- **Canada region** (`ca`) with three detectors:
  - `ca_sin`: Social Insurance Number. Uses `stdnum.ca.sin`. Nine digits with Luhn
    check; first digit `[1-7]` or 9 (temporary residents). Only the formatted
    `NNN-NNN-NNN` form is matched; the compact 9-digit form shares the Luhn
    shape with `fr_siren` and is omitted to avoid cross-region collisions.
    Default-on, `feasibility="high"`.
  - `ca_bn`: Business Number. Uses `stdnum.ca.bn`. BN15 form only: 9-digit root
    plus 2-letter program code plus 4-digit reference (`\d{9}[A-Z]{2}\d{4}`).
    The bare 9-digit root is not matched as it overlaps with the SIN shape.
    Opt-in, `feasibility="medium"`.
  - `ca_bc_phn`: British Columbia Personal Health Number. Uses `stdnum.ca.bc_phn`.
    10 digits, first digit always 9, MOD-11 check. Compact and formatted
    (`NNNN NNN NNN`) forms accepted. Province-specific; opt-in,
    `feasibility="medium"`.
- `scripts/gen_coverage.py` now recognizes `ca` as Canada.
- **Latvia region** (`lv`) with one default-on detector:
  - `lv_pk`: personal code (personas kods). Uses `stdnum.lv.pvn`. Matches the
    hyphenated `DDMMYY-CNNNN` form and the `32NNNN-NNNNN` form issued since July
    2017. Both carry a mod-11 check digit, and the validator also rejects an
    impossible birth date in the old form. The bare 11-digit form overlaps
    `ee_ik`, `lt_asmens`, and `pl_pesel`; matching it would let the alphabetical
    tie-break relabel Polish PESELs as `lv_pk`, so it is left out. Numbers that
    start above 3 belong to legal entities and stay with `intl_eu_vat`.
- `scripts/gen_coverage.py` now recognizes `lv` as Latvia.
- **Switzerland region** (`ch`) with three default-on detectors, all
  `feasibility="high"`:
  - `ch_ahv`: AHV/AVS social security number. Uses `stdnum.ch.ssn`. Thirteen
    digits starting with `756` and an EAN-13 check digit, in the dotted
    `756.NNNN.NNNN.NN` or compact form. The fixed prefix keeps the compact form
    apart from `ro_cnp` and `si_emso`.
  - `ch_uid`: business identifier (UID). Uses `stdnum.ch.uid`. Requires the `CHE`
    prefix, as in `CHE-123.456.789`, with a mod-11 check digit. The bare 9-digit
    form is not matched because it would compete with `fr_siren` and `us_ssn`.
  - `ch_vat`: VAT number. Uses `stdnum.ch.vat`. The UID followed by `MWST`, `TVA`,
    `IVA` or `TPV`. It is a separate detector so the suffixed form gets its own
    label; being longer, it wins over `ch_uid` on the same text.
- **Norway region** (`no`) with three detectors:
  - `no_fodselsnummer`: national identity number. Uses `stdnum.no.fodselsnummer`.
    Eleven digits with two mod-11 check digits and a birth date, including D- and
    H-numbers. Matches compact, `DDMMYY NNNNN` and `DDMMYY-NNNNN` forms.
    Default-on, `feasibility="high"`. About 13% of random valid numbers also
    pass an older 11-digit detector, and about 10% get the `lv_pk`, `gr_amka`
    or `hr_oib` label instead because those sort first. The value is still
    redacted, and `prefer=["no"]` gives the Norwegian label. In the other
    direction, `no` sorts before `pl` and `pt`, so the rare PESEL or NISS that
    also passes both checks is now labelled `no_fodselsnummer`. That was about
    0.1% of random valid samples of each.
  - `no_mva`: VAT number. Uses `stdnum.no.mva`. An organisation number starting
    with 8 or 9 plus the mandatory `MVA` suffix, with an optional `NO` prefix.
    Default-on, `feasibility="high"`.
  - `no_orgnr`: organisation number. Uses `stdnum.no.orgnr`. Nine digits starting
    with 8 or 9, compact or spaced as `NNN NNN NNN`. A mod-11 check on a bare
    9-digit number is too weak to share the default set with `us_ssn`,
    `fr_siren` and `nl_bsn`, so it is opt-in with `feasibility="medium"`.
- **Iceland region** (`is`) with one default-on detector:
  - `is_kennitala`: personal and organisation identity code. Uses
    `stdnum.is_.kennitala`. Only the hyphenated `DDMMYY-NNNN` form is matched;
    the validator checks the date (day plus 40 for organisations), the mod-11
    check digit and the century digit (9 or 0). The bare 10-digit form would
    compete with `pl_nip` and `us_npi`. About 89% of personal kennitalas are
    also valid CPR numbers and get the `dk_cpr` label, since `dk` wins the
    tie-break; pass `prefer=["is"]` for the Icelandic label. Organisation
    kennitalas are not valid CPR dates and keep their own label. In the other
    direction, about 0.1% of random valid `se_orgnr` values and about 0.65% of
    random valid `se_personnummer` values now get the `is_kennitala` label. The package directory is `is_` because
    `is` is a Python keyword; the region code stays `is`. `feasibility="high"`.
- **Australia region** (`au`) with three detectors:
  - `au_abn`: Australian Business Number. Uses `stdnum.au.abn`. Matches only the
    spaced `NN NNN NNN NNN` form, with a mod-89 check. The compact 11-digit form
    is left out: `au` sorts first, so matching it would relabel Belgian, Croatian
    and Polish numbers that happen to pass. Default-on, `feasibility="high"`.
  - `au_tfn`: Tax File Number. Uses `stdnum.au.tfn`. Eight or nine digits with a
    weighted mod-11 check. Opt-in, `feasibility="medium"`: about half of all
    valid TFNs also pass an existing default detector such as `us_ssn`.
  - `au_acn`: Australian Company Number. Uses `stdnum.au.acn`. Nine digits with a
    mod-10 check. Opt-in, `feasibility="medium"`, for the same reason as
    `au_tfn`.
- **New Zealand region** (`nz`) with one default-on detector:
  - `nz_ird`: IRD number. Uses `stdnum.nz.ird`. Eight or nine digits with a
    two-pass mod-11 check, in the range 10,000,001 to 149,999,999. Only the
    hyphenated `NN-NNN-NNN` and `NNN-NNN-NNN` forms are matched. The bare form
    would compete with `dk_cvr`, `fr_siren` and `us_ssn`. `feasibility="high"`.
- Liechtenstein (`li`) is not covered. `stdnum.li.peid` accepts any 4 to 12
  digits with no check digit, which cannot be told apart from other numbers.
  Iceland's VAT number (`stdnum.is_.vsk`) is skipped for the same reason.
- `scripts/gen_coverage.py` now recognizes `au`, `ch`, `is`, `no` and `nz`.
- Ten regions from Latin America, Asia, Africa and the Middle East. Collision
  figures below come from 20,000 random valid values per new detector checked
  against the existing default detectors, and from random valid values of each
  existing digit detector checked against the new ones. Unless a detector says
  otherwise, no value in either direction was accepted by the other side and no
  existing label changed.
- **Brazil region** (`br`) with two default-on detectors, both
  `feasibility="high"`:
  - `br_cpf`: individual taxpayer number (CPF). Uses `stdnum.br.cpf`. Matches
    `NNN.NNN.NNN-NN` and `NNNNNNNNN-NN`, with two mod-11 check digits. The bare
    11-digit form is left out because it is shared with `pl_pesel`, `hr_oib`,
    `tr_tckimlik` and others. A CPF right after a digit and a dash, as in
    `99-123.456.789-09`, is not matched.
  - `br_cnpj`: company number (CNPJ). Uses `stdnum.br.cnpj`. Matches
    `NN.NNN.NNN/NNNN-NN` only, including the alphanumeric form with uppercase
    letters in the first twelve positions. The bare 14-digit form would compete
    with `fr_siret`.
  - A CPF or CNPJ followed directly by `-digits` is redacted in full and the
    trailing digits stay. Before, a `us_ssn`, `us_itin` or `us_ein` match
    straddling the end of the ID could cover those digits and leave the start
    of the ID visible. In a fuzz of 40,000 texts built around these shapes, 13
    kept a few trailing digits that the previous default redacted.
- **Mexico region** (`mx`) with two default-on detectors, both
  `feasibility="high"`:
  - `mx_curp`: population registry code (CURP). Uses `stdnum.mx.curp`. Eighteen
    characters: four letters, birth date, sex (`H` or `M`), state code, three
    consonants, a homonym character and a check digit. Blocked name prefixes
    are rejected.
  - `mx_rfc`: taxpayer registry code (RFC). Uses `stdnum.mx.rfc` with
    `validate_check_digits=True`, so the homoclave and the mod-11 check
    character are verified. Matches the 13-character personal and the
    12-character company form, compact or split as `ABCD-YYMMDD-XXX` or
    `ABCD YYMMDD XXX`. The 10-character form without a homoclave has no check
    and is not matched. A CURP starts with an RFC-shaped prefix, but the
    longer CURP wins. One of 20,000 random valid RFCs also passed `fr_tva` and
    kept that label.
  - Both detectors match uppercase letters only, like `es_dni` and `gb_nino`.
- **Chile region** (`cl`) with one default-on detector:
  - `cl_rut`: RUT/RUN. Uses `stdnum.cl.rut`. Matches the dotted
    `NN.NNN.NNN-K` form, with one or two leading digits, and the undotted
    `NNNNNNNN-K` form with an eight-digit body, neither starting with 0. The
    mod-11 check character is a digit or `K` in either case. An undotted
    seven-digit body has the `fi_ytunnus` shape and `cl` sorts first, so that
    form is not matched. `feasibility="high"`. The check accepts about 9% of
    random `NNNNNNNN-N` strings. That includes Israeli numbers written that way
    when `il_idnr` is on; pass `prefer=["il"]` for the Israeli label. It stays
    default-on because `fi_ytunnus` already accepts the similar `NNNNNNN-N`
    shape. A RUT right after a digit and a dash, as in `ref 20-12345678-5` or
    `2024-12345678-5`, is not matched. In a list joined only by dashes,
    `12.345.678-5-12.345.678-5`, the second RUT is left as is; `br_cpf` behaves
    the same way.
- **Argentina region** (`ar`) with one default-on detector:
  - `ar_cuit`: tax identification number (CUIT/CUIL). Uses `stdnum.ar.cuit`.
    Matches only the hyphenated `NN-NNNNNNNN-N` form with a known type prefix
    (20, 23, 24, 27, 30, 33, 34, 50, 51 or 55) and a mod-11 check digit. The
    bare 11-digit form would compete with `pl_pesel` and `hr_oib`.
    `feasibility="high"`. The DNI is not covered: it is seven or eight bare
    digits with no check digit.
- **India region** (`in`) with two default-on detectors, both
  `feasibility="high"`. The package directory is `in_` because `in` is a
  Python keyword; the region code stays `in`.
  - `in_aadhaar`: Aadhaar number. Uses `stdnum.in_.aadhaar`. Twelve digits
    starting with 2 to 9, a Verhoeff check digit, and no palindromes. Only the
    grouped `NNNN NNNN NNNN` and `NNNN-NNNN-NNNN` forms are matched. The bare
    form has the `be_eid` and `es_nss` shape, and a single check digit passes by
    chance one time in ten. The number is not matched when another digit group
    sits right next to it, joined by a space or a dash, so a 16-digit card
    number written `2345-6789-0124-4567` or `2345 6789 0124 4567` is not
    matched in part. Two Aadhaar numbers separated by a single space are not
    matched either. A group right after `+` is a phone shape and is skipped.
  - `in_pan`: Permanent Account Number. Uses `stdnum.in_.pan`. `AAAAA9999A` in
    uppercase only, like `es_dni` and `gb_nino`. The fourth letter is a holder
    type and the serial is not `0000`. There is no check digit, but the letter
    and digit layout is distinctive, and no existing detector accepted any of
    the 20,000 samples.
- **South Africa region** (`za`) with one default-on detector:
  - `za_idnr`: identity number. Uses `stdnum.za.idnr`. Thirteen digits with a
    `YYMMDD` birth date, a citizenship digit of 0 or 1 and a Luhn check digit,
    compact or spaced as `YYMMDD NNNN NNN` or `YYMMDD NNNN NN N`.
    `feasibility="high"`. About 1.1% of random valid numbers also pass
    `si_emso`, `ro_cnp` or `fr_nif` and keep that label because those sort
    first; pass `prefer=["za"]` for `ZA_IDNR`. In the other direction, about
    0.1% to 0.3% of random valid `ro_cnp` and `si_emso` values also pass
    `za_idnr`, and their labels do not change.
- **Israel region** (`il`) with one opt-in detector:
  - `il_idnr`: identity number (Teudat Zehut). Uses `stdnum.il.idnr`. Nine
    digits, or `NNNNNNNN-N`, with a Luhn check digit. Opt-in,
    `feasibility="medium"`. The compact form uses the same Luhn check as
    `fr_siren`, so every valid compact number is also a valid SIREN and gets
    the `fr_siren` label unless `prefer=["il"]` is passed. About one in ten
    valid `nl_bsn`, `pl_regon`, `pt_nif`, `us_ssn` and `us_rtn` values also
    passes `il_idnr`. A number right after a digit and a dash is not matched.
- **Turkey region** (`tr`) with one default-on detector:
  - `tr_tckimlik`: T.C. Kimlik number. Uses `stdnum.tr.tckimlik`. Eleven bare
    digits, the first not zero, with two check digits that pass by chance one
    time in a hundred. Default-on, `feasibility="high"`. About 21% of random
    valid numbers also pass an older 11-digit detector, mostly `hr_oib` (9.6%),
    `pt_niss` (6.5%) and `pl_pesel` (3.5%), which win the tie-break. The value
    is still redacted, and `prefer=["tr"]` gives the Turkish label. In the other
    direction, about 1% of random valid `be_bis`, `de_idnr`, `hr_oib`,
    `pl_pesel`, `pt_niss` and other 11-digit values also pass, and their labels
    do not change because `tr` sorts after them. A number right after `+` is
    not matched, so E.164 phone numbers such as `+31612345678` are left to the
    phone detectors. Just under 1% of random 11-digit strings that start with
    1 to 9 pass the check (0.94% to 0.97% across runs). That is lower than
    detectors already on by default, which accept this share of random strings:
    `hr_oib` 9.9%, `pt_niss` 6.9% and `pl_pesel` 1.9%. `tr_tckimlik` stays
    default-on.
- **South Korea region** (`kr`) with one default-on detector:
  - `kr_rrn`: resident registration number. Uses `stdnum.kr.rrn` with
    `allow_future=False`. Only the hyphenated `YYMMDD-NNNNNNN` form is matched;
    the validator checks the date, the century and sex digit, a place-of-birth
    code up to 96 and the mod-11 check digit. The bare 13-digit form would
    compete with `ro_cnp`, `si_emso` and `za_idnr`. `feasibility="high"`. As
    with the Brazilian IDs, an RRN followed directly by `-digits` is redacted in
    full and the trailing digits stay; 3 of 20,000 fuzzed texts kept trailing
    digits that an `fi_ytunnus` match used to cover.
  - Numbers issued since October 2020 have random back digits, so most of
    them fail the stdnum place-of-birth and check-digit rules. Without the
    rule below, `RRN 201015-3123456` came out as `RRN 201015-{{SI_MATICNA}}` and the
    birth date stayed visible. A hyphenated RRN is now also accepted when the
    sex digit is 3, 4, 7 or 8 and the `YYMMDD` birth date is a real date from
    2020-10-01 up to today. The place code and check digit are not checked on
    that path. The bare 13-digit form is not matched by the pattern and still
    needs the full stdnum check when the detector is called directly.
- **China region** (`cn`) with one default-on detector:
  - `cn_ric`: resident identity card number. Uses `stdnum.cn.ric`. Eighteen
    characters: a county code checked against the stdnum location table, a
    `YYYYMMDD` birth date, a sequence number and an ISO 7064 mod 11-2 check
    character (a digit or `X` in either case). `feasibility="high"`. The stdnum
    validator raises `KeyError` for a province code with no county entry; the
    detector reports such a value as invalid instead of crashing. The older
    15-digit cards are not covered.
- `scripts/gen_coverage.py` now recognizes `ar`, `br`, `cl`, `cn`, `il`, `in`,
  `kr`, `mx`, `tr` and `za`.
- `TokenMap` is now exported from the top-level `piigex` package.
- `scripts/bench.py` has new options. `--corpus transcript` switches to a corpus
  of chat turns, code and JSON lines with generated identifiers. `--configs` times
  `clean()` for named Scrubber configs such as `all`, `regions_us` or `secrets`, and
  `--adversarial-kb` adds a run on repeated `AB12 ` groups. Every case now gets an
  untimed warm-up call first.
- **Context keywords for label ties.** Detectors can list keywords in a new
  `context` ClassVar, and the engine uses them when two or more candidates match
  the same span. The detector whose keyword ends nearest before the value, within
  48 characters on the same line, gets the label. `NPI: 1234567893` is now labelled
  `US_NPI` instead of `BG_PNF`, `routing 011000015` is `US_RTN` instead of
  `FR_SIREN`, and `T.C. Kimlik No 57490335624` is `TR_TCKIMLIK`. Matching ignores
  case, a space in a keyword also matches `-`, `_` or `.`, and a digit may follow a
  keyword directly (`PNF1234567893`). Keywords change the label only. Spans,
  validity and what `clean()` redacts stay the same, and with no keyword in range
  the label is the one chosen before.
  - 41 default detectors have keywords: every detector in a colliding pair, plus
    `pl_pesel`, `pt_niss` and `tr_tckimlik`. The keywords are the identifier's
    official name and common abbreviations in English and the local language.
    Abbreviations that are also everyday words ("btw", "nip", "cpr", "aba") are
    used only inside phrases such as "btw nummer" or "numer nip", so chat like
    "btw, here is the number" keeps the usual label.
  - `scripts/collisions.py` lists the default detectors that accept the same
    `VALID_*` test sample and writes `docs/collisions.md`. A test fails when a
    detector listed there has no `context`.
  - `Scrubber` raises `ValueError` when `context` is not a tuple, or for a keyword
    that is empty, not lowercase, longer than 40 characters, or has whitespace
    other than single spaces between words. `context` on `value_group` and
    `key_aware` detectors is ignored.
  - With no keyword in range, the scan runs no extra validator calls. A tie only
    costs a keyword search over at most 49 characters.

- **Redaction strategies.** `Scrubber(strategy=...)` picks what replaces a match in
  `clean()` and `clean_json()`: `"token"` (the default, unchanged), `"mask"` or
  `Mask(keep=4, char="*")`, `Hash(key=..., length=12)`, or any callable that takes a
  `Match` and returns a string. `Mask` and `Hash` live in the new `piigex.strategies`
  module. A wrong strategy raises in `Scrubber(...)`, not at clean time.
  - A mask replaces letters and digits except the last `keep` and leaves spaces and
    punctuation in place (`**** **** **** 1111`). A value with `keep` or fewer letters
    and digits is masked whole. Secrets, `value_group` values and their fragments,
    keyed JSON secrets and any match that overlaps a credential value always become 8
    mask characters, so their tail and length stay hidden. The tail of other values is
    real data, so a mask is not anonymisation.
  - A hash renders `{{ES_DNI_<digest>}}`, where the digest is HMAC-SHA256 of the
    matched text under a key of at least 16 bytes, cut to 12 to 64 hex characters, and
    a value keeps its digest when it changes label, except a secret assignment value
    that `prefer` moves to `secrets_assignment` from a structured ID on the same
    span. Separator and case variants share a
    pseudonym for structured IDs; emails and IPs keep their separators, and secrets are
    hashed exactly. The key is not shown in `repr()`, in error messages or in maps, but
    a pickled `Hash` holds it. Anyone with the key can recover values by trying
    candidates.
- **Reversible `clean`.** `TokenMap` now records each token it hands out with the
  detector and the first raw value, and `TokenMap.to_map()` returns the map format of
  the transcript redactor. `restore` reads it, so `restore(clean(text), tm.to_map())`
  gives back the text. `restore` also handles hash tokens and custom `token_format`
  keys, which it matches literally, longest first. If one token would stand for two
  values (a hash collision, or two custom detectors with the same `token`), `TokenMap`
  raises `ValueError` naming the detector only.
- `piigex scrub -o OUT` writes the output to a file, and `piigex scrub --map MAP` writes
  the map for `piigex restore` (it implies `--stable-tokens`). The map is written
  atomically, before the output. `--map` is refused when it is `-`, the `-o` file, or the
  file that standard input or standard output is redirected to, and `-o` is refused when
  it is the standard input file; nothing is written then.
- `Scrubber.clean_json(obj, token_map=...)` takes a `TokenMap` like `clean()` does.
- **Names file and keep list for transcripts.** `piigex transcript --names-file FILE`
  reads people to redact from a UTF-8 file, one full name per line, and joins them to
  `--name`. `--keep "FULL NAME"`, `--keep-file FILE` and `TranscriptRedactor(keep=...)`
  stop automatic finding from taking a place, product or team name ("Hello Costa
  Rica!") for a person.
  - The keep list applies to every way a name can be found (cues, greetings, sign-offs,
    speaker labels, JSON fields, git identities, mailboxes, host names) and matches
    whole names, ignoring case and accents. `--keep "Costa Rica"` does not stop "Ana
    Costa" from being redacted.
  - A one-word entry never takes the first or last word away from a longer name that
    was found, so a real person's first name or surname is still redacted. A middle
    name has no such protection.
  - Names given with `--name`, a names file or `--self` always win over the keep list.
    The CLI warns once, with a count, when a name is in both.
  - `result.report["kept"]` counts the names the keep list dropped.
  - A names or keep file that is `-`, the output or the map is refused. An unreadable
    or non-UTF-8 file exits 2 with a message that names the path only.
- **Identity lines in transcripts.** `piigex transcript` now finds names on lines that pair
  a name with an address, a commit or a role, in tool output and code blocks as well as in
  the conversation. The shapes are a name before `<email>` (also after `Commit:`, in `git
  log --format='%an <%ae>'` output and in `On ..., Name <email> wrote:`), `From:`, `To:`,
  `Cc:`, `Bcc:` and `Reply-To:` headers, `git shortlog` blocks, `git blame` lines and
  porcelain `author` lines, header keys such as `owner:` and `maintainers:` with YAML lists
  and CITATION.cff name pairs, CSV exports with an email column, "This is Name from ..." in
  the conversation, and JSON name fields (`firstName` with `lastName`, `name` under
  `contact` or beside an email, `displayName` beside an email, `"authors": [...]`), both
  parsed and inside tool output text, where a pair counts only within 300 characters. These
  lines are also read inside Claude Code's numbered Read output. A name must be 2 to 4
  words. Titles stay outside the token, middle initials are dropped, and `Last, First` is
  turned around in mail headers, quoted display names and quoted CSV name fields. The name
  as written becomes one token, and an initial never becomes an alias. Team, service,
  company and calendar display names and placeholders such as `Foo Bar` or `John Doe` are
  skipped through two new word lists, and `--keep` drops a name found this way like any
  other. A person another cue found keeps the aliases that cue gives. The new anchors and
  their known limits are described in docs/transcript.md.

- `Detector.needs_context`: a pattern for values that count only after one of the
  detector's `context` keywords on the same line, or under a JSON key that names one.

### Changed

- `restore` moved to the private module `piigex._valuemap`, and `import piigex` now
  loads it directly instead of through the transcript package. `piigex.restore` and
  `piigex.transcript.redactor.restore` are the same function, and `import piigex` still
  does not load the transcript word lists.
- `piigex scrub` reads its input as UTF-8 and writes UTF-8, whatever the locale
  encoding (often Windows-1252 on Windows) is. A UTF-8 byte order mark on the input is
  dropped. Bytes that are not valid UTF-8 are kept with `surrogateescape` and come out
  unchanged; with `--map` the map then records `source_encoding`, so `piigex restore`
  gives back the input byte for byte.
- Passing `token_map` to `clean()` or `Scrubber(...)` without `stable_tokens=True` now
  raises `ValueError`. It used to be ignored, which would give an empty map and a
  restore that does nothing. With the mask and callable strategies it raises too.
- With a `TokenMap` (or `scrub --map`), `token_format` must put a character that is
  not a letter, digit or `_` right before and right after `{name}`, so `restore` cannot
  replace the start of a longer token. Without a map any format works as before.
- `piigex scrub` keeps the input's line endings: LF stays LF and CRLF stays CRLF, also
  on Windows, where text mode used to turn LF into CRLF.
- `piigex scrub --json` input must be UTF-8, as RFC 8259 asks; other bytes exit 2 with
  nothing written. A value that cannot be written as UTF-8 (a lone surrogate from a
  JSON `\ud800` escape) also exits 2 with nothing written. When writing to standard
  output fails after the map was written, the map is put back as it was.
- A context keyword now outranks `prefer` when it picks a label.
  `Scrubber(prefer=["hr"])` still labels `PESEL 96481834803` as `pl_pesel`, while the
  bare `96481834803` is `hr_oib`. This
  only happens when a keyword of one of the tied detectors is in range; otherwise
  `prefer` works as before.
- The scan engine is much faster. Measured with `scripts/bench.py` on a busy machine
  (medians, see `docs/benchmarks.md`), `Scrubber().clean()` on the 2 MB mixed corpus
  went from 0.13 to 4.2 MB/s, and with every detector enabled from 0.08 to 1.8 MB/s.
  On the 2 MB transcript corpus, which holds many more distinct identifiers, the
  default config went from about 0.1 to 1.5 MB/s and `regions=["us"]` from 1.4 to 9
  MB/s. Repeated `AB12 ` groups went from 0.02 to 0.23 MB/s. The old engine ran one
  alternation of all detector patterns. Most patterns start with a lookbehind, which
  turns off the regex engine's first-character skip, so every pattern was tried at
  almost every character. The engine now reads each pattern's parse tree to find a
  cheap condition that every match must meet: its first character, the character
  before it, or a rare character at a fixed offset. Short lane regexes that begin
  with a plain character class find the candidate starts, and the full patterns only
  run there. Validators run lazily in resolution order, and each distinct value is
  checked at most once per scan. Results for the built-in detectors are the same as
  before. A test compares them with a frozen copy of the old engine over a corpus
  built from every detector's test samples. The first `Scrubber` built in a process
  takes 0.1 to 0.2 s to compile its lanes, and later ones with the same detectors
  reuse them. Patterns with a backreference, a conditional or a global inline flag
  such as `(?a)` still work, but are searched on their own because joining them with
  other patterns would change what they match.
- **Separator and Unicode tolerant matching.** Detectors now match on a folded copy
  of the text, so common spellings of an identifier no longer stay in clear. Every
  Unicode space (no-break, narrow no-break, thin, ideographic) counts as a space,
  line and paragraph separators as a line break, Unicode hyphens and the minus sign
  as `-`, full-width ASCII as ASCII, and decimal digits of any script as ASCII
  digits. Zero-width spaces, soft hyphens, direction marks and the BOM are ignored,
  so `ES9121000418` + U+200B + `450200051332` is one IBAN instead of a leaked half
  labelled `{{BG_PNF}}`. Offsets and `Match.value` still refer to the original text,
  and the text around a match comes back byte for byte. See
  [docs/api.md](docs/api.md#folded-characters-and-separators).
  - When a text holds a character that folds, the engine also scans the original
    text and keeps what it finds outside the folded matches, so folding never
    redacts less than the same detectors would on the unfolded text.
    `scripts/compare_matching.py` checks that the new patterns never redact less
    than the previous ones on its corpora. A zero-width space that joins a card
    number to the next digits still leaves the card redacted. Where a folded match
    covers only part of such a match, the rest is reported as a fragment, and a
    mask hides it as a fixed run of 8 characters.
  - `intl_iban` accepts lowercase IBANs, groups split by `-` or `.`, and one line
    break between two space-separated groups. A spaced IBAN followed by a short word
    or number (`... 1332 AND more`, `... 1332 2024`) used to take the extra group,
    fail the checksum and stay in clear; the match is now cut back to the longest
    form that passes.
  - `es_dni` accepts `12345678-Z`, `12.345.678-Z`, `12345678 Z` and `12345678z`.
    A lowercase letter after a space is not accepted, because Spanish `y`, `a`,
    `o` and `e` are words. `es_nie` accepts a `-` after the first letter, a `-` or
    space before the check letter, and an all-lowercase form.
  - `intl_credit_card` accepts groups split by dots, and one line break in place of
    one space.
  - `intl_email` accepts accented Latin letters in the local part and the domain,
    composed or decomposed, `%40` for `@`, and punycode TLDs such as `xn--p1ai`.
    Earlier versions turned `núñez@example.com` into `núñ{{EMAIL}}`. Addresses in other
    scripts, such as Cyrillic or Greek, are still not matched.
  - Stable tokens and hash digests use the folded value, so the ASCII and
    Arabic-Indic spellings of one card number share a token and a digest, and the
    composed and decomposed spellings of one email share a token. The map keeps the
    first raw spelling.
  - Custom detectors receive folded candidates in `validate()` and `normalize()`. A
    pattern that relies on a no-break space or a full-width character still matches
    through the scan of the original text.
  - Cost: text with no foldable character pays one regex check, about 1.6% of a
    scan on 1 KB of non-ASCII text. Text with a no-break space or any other folded
    character runs both scans, so NBSP-heavy French text cleans at about 40% of
    the throughput without folding on the bench corpus, and CJK text with full-width punctuation
    at about 44%. The mixed and transcript corpora run at about 87% and 89%, and CJK,
    Thai, Cyrillic and Arabic text with no folded character at about 69%. These are
    medians of five alternating runs on a slow, shared virtual machine.
- `scripts/bench.py` has three more corpora: `--corpus script` (CJK, Korean, Thai,
  Russian and Arabic lines with ASCII samples), `--corpus script_folded` (the same
  with full-width punctuation in some lines) and `--corpus french` (French prose
  with no-break spaces). `scripts/compare_matching.py --base PATH` runs the working
  tree and another checkout on fixed-seed corpora and fails when a character the
  other checkout redacts is in clear now. `scripts/gen_fold_table.py` writes the
  folding table.
- Digits right after a digit and a full stop no longer start a match, so `-3.7037902`
  stays as written. Integer parts still match: `4111111111111111.0` is a card. The
  same rule leaves `backup.2024.12.10.123456789` alone, which earlier versions redacted.
- `intl_bic` redacts a BIC made only of letters (`DEUTDEDB`) only after BIC, SWIFT,
  bank or IBAN on the same line, or under a JSON key with one of those words.
  `DATABASE` and `USERNAME` stay as written. BICs with digits (`CITIUS33`) are
  unchanged.
- `intl_ipv4` no longer redacts `0.0.0.0`, loopback, `255.255.255.255`, netmasks,
  multicast or reserved addresses. Private and link-local addresses are still redacted.
- `intl_mac` no longer redacts `00:00:00:00:00:00` or `ff:ff:ff:ff:ff:ff`.
- `secrets_assignment` keeps a closing bracket that belongs to a call before the key
  (`f(token=abc123def)`), leaves `str`, `bytes`, `int`, `bool`, `Any`, `SecretStr`,
  `SecretBytes` and `Optional[...]` of those alone inside an argument list, and in
  `key: T = value` redacts the value, plus `T` unless it is one of those types, so
  `password: str = "hunter22"` no longer leaks. `password=password` is now redacted.
  Code such as `await getToken();`, `$(cat ~/.openai)`, backtick commands and
  `api_key=api_key` is still redacted on purpose: a Markdown-quoted password looks the
  same.

### Fixed

- On Windows, `piigex transcript` and `piigex scrub` retry a rename for about 0.3 s
  when it fails with "Access is denied": a virus scanner or the search indexer can hold
  a just-written map open for a moment. A lasting failure still exits 2 as before.
- `clean_json` with `stable_tokens=True` and no persistent `TokenMap` used a new map
  for every string, so two fields could both become `{{ES_DNI_1}}` for different
  values. It now uses one map per call, numbering `{{ES_DNI_1}}` and `{{ES_DNI_2}}`.
  This changes the output for callers who relied on per-string numbering.
- A validator that raised an exception crashed `scan()` and `clean()`.
  `stdnum.cn.ric` raises `KeyError` on some province codes, and fuzzing found
  `ValueError` and `IndexError` in two secrets validators on input they do not
  expect. Such a value now counts as valid in the main scan, the value-group pass
  and the key-aware JSON path, so it is redacted: a crashed check must not leave
  the value in the output. If `normalize` raises, stable tokens use the raw value.
  `KeyboardInterrupt` and `SystemExit` still propagate.
- `pl_regon` matched the last 14 digits of a longer digit run, because its
  14-digit branch had no left guard. `ref 919259818400008` became
  `ref 9{{PL_REGON}}`. Both forms now need a non-digit, or the start or end of
  the text, on each side, like `pl_nip` and `pl_pesel`. Letters may touch the
  number, so `REGON192598184` and `REGON19259818400008` are still redacted.
- A value right after a lookalike that failed its checksum was not redacted. With
  `validate=True`, the scanner jumped to the end of the invalid candidate, so
  `1234 5678 9012 3456 4111111111111111` kept the real card number and
  `DE00 0000 0000 192.168.1.20` kept the IP address. The scanner now tries again from the
  next character. `scan()` no longer reports an invalid candidate that overlaps a valid
  match. Text full of IBAN-like groups that fail the checksum scans slower than before.
- `piigex.__version__` reported 0.1.0 after the 0.2.0 release. It is now read from the
  installed package metadata, and a test checks it against `pyproject.toml`.
- The README said `regions=[...]` could turn on opt-in detectors. It cannot; only
  `detectors=[...]` does, and the README now says so.
- Transcript redaction missed some names, accounts and hosts. It now registers
  strong introductions whose first name is a weekday, month or nationality
  (`me llamo Domingo Gil`), weak introductions with a weekday or month as a
  middle name (`I'm Ana Abril Gil`), and greetings, signatures and titles whose
  surname is on a curated list of surnames that are also common words. On one
  list the surname also matches alone, capitalized only (`Hi Jo Park,` then
  `Park`). On the other, for words such as `Read`, `Long` or `Field`, only the
  full name is redacted. It ends an introduction at `Can` or
  `Will` after two name words. It captures accounts and hosts from `ssh` and
  `mosh` targets anywhere on a line, and from `scp`, `sftp` and `rsync` targets
  where a command starts: at a line start, after a prompt, a backtick, `sudo`,
  `&&`, `||`, `;`, `|` or `(`, or after a list marker. The arguments before the
  target must be options or paths. It also reads indented prompts, octal escapes such as
  `\033` and `\007`, and more window title forms. A Windows profile now ends at
  `<DIR>`, `(`, a folder name such as `Desktop`, or a capitalized common word
  such as `Then`.
- Region codes are case-insensitive in `Scrubber(regions=...)`, `TranscriptRedactor`
  and `--regions`. Before, `piigex scrub --regions ES,IT,intl`, the form its own help
  suggested, matched no Spanish or Italian detector and left a DNI in the output. The
  help now shows `es,it,intl`. A single string such as `regions="es"` counts as one
  region.
- `piigex scrub --json` and `piigex scan --json` exit 2 with
  `piigex: invalid JSON input ...` on malformed or too deeply nested JSON, instead of
  a traceback and exit 1.
- `piigex scan` reads stdin as UTF-8 and drops a byte order mark, as `scrub` does.
  It used the locale encoding and kept the mark, so `scan --json` failed on a file
  that `scrub --json` accepted, and offsets could differ from `scrub`'s text.
  `scan --json` input that is not UTF-8 exits 2. Offsets now count code points of
  the text after the mark. They also count each `\r` of a CRLF line ending, so on CRLF
  input a match starts one character later for each line before it than in 0.2.0.
- `piigex scrub --json` and `piigex scan --json` exit 2 with
  `piigex: invalid JSON input: number too long` on an integer of more than 4,300 digits,
  Python's limit for converting a string to an int, instead of a traceback.
- `piigex --help` and the subcommand help describe `scan --json`, `scrub -o` and
  `restore` correctly, and `--regions`, `--detectors`, `--exclude`, `--no-secrets` and
  `restore --map` have help text.
- `piigex transcript` missed a `mosh user@host` target unless the text also held
  `ssh`, `scp`, `sftp` or `rsync`. It now gives `{{USER_n}}@{{HOST_n}}` like the
  others.
- **Unknown detector names and region codes now raise an error.** A typo such as
  `Scrubber(detectors=["es_dnii"])` or `piigex scrub --detectors es_dnii` used to
  run with no detector and return the text unredacted. Now every entry of
  `detectors`, `exclude`, `regions` and `prefer` must be a registered detector name
  or region code. `Scrubber`, `TranscriptRedactor` and `get_detectors` raise
  `ValueError` naming each unknown entry, and `piigex scrub`, `scan` and
  `transcript` print the message and exit with status 2 before reading input or
  writing any file. `exclude` may still name a known detector that is not
  active. On the command line, empty entries such as the one in
  `--detectors es_dni,` are skipped. An entry that is not a string raises
  `TypeError`, and an unknown `min_feasibility` raises `ValueError` instead of
  falling back to `medium`.
- **Regions with only opt-in detectors now raise an error.** `il` and `secrets`
  have no default-on detector, so `regions=["es", "il"]` used to give the Spanish
  detectors only. Naming such a region in `regions` or `--regions` now raises
  `ValueError` that lists its detectors, to be named in `detectors` instead. The
  transcript redactor adds the secrets detectors itself, so `regions=["secrets"]`
  works there unless `secrets=False` (`--no-secrets`), which conflicts with it.
- **A selection that leaves no detector now raises an error.** When `regions` or
  a non-empty `detectors` is given and nothing is left to run, for example a
  region whose detectors are all excluded, `Scrubber` and `TranscriptRedactor`
  raise `ValueError("no detectors selected")` and the CLI exits with status 2. An
  explicit `detectors=[]` still finds nothing without an error.
- **Behaviour change.** Code that passed unknown names or codes, an opt-in-only
  region or a selection with no detector, all silently accepted before, now gets
  `ValueError`. `detectors` and `exclude` now ignore case like `regions` and
  `prefer`: before, `--detectors ES_DNI` matched nothing. A single string for
  `detectors` or `exclude` is now one entry; before, it was tested as a substring,
  so `detectors="es_dni"` also matched any detector name inside that string.
  `min_feasibility` ignores case too: `"High"` used to fall back to medium
  silently and now means high, and an unknown value raises.
- `intl_ipv4` and `intl_mac` now redact an address right before a full stop that
  ends it, as at the end of a sentence (`ip 10.0.0.5.`). A full stop followed by a
  letter, digit, `_`, `-` or another full stop still blocks the match, so version
  strings and file names such as `1.2.3.4.5`, `pkg-1.2.3.4.whl` and
  `00:11:22:33:44:55.txt` stay as written.

## [0.2.0] - 2026-05-18

### Added

- **US region** with nine Tier-1 detectors, all default-on with
  `feasibility="high"`:
  - `us_ssn`: Social Security Number. stdnum-backed. Rejects reserved
    areas (000, 666, 9xx), group 00, serial 0000, and the known
    promotional numbers. Accepts hyphenated and compact forms.
  - `us_ein`: Employer Identification Number. stdnum-backed; enforces
    the IRS prefix table. Hyphenated form only; the compact 9-digit
    form would collide with `us_rtn` and `us_ssn`.
  - `us_itin`: Individual Taxpayer Identification Number. stdnum-backed.
    Requires the 9xx area and an IRS-published middle group (70-99
    excluding 89 and 93).
  - `us_atin`: Adoption Taxpayer Identification Number. Hand-rolled to
    enforce the IRS-reserved middle group 93; `stdnum.us.atin` is
    shape-only and would otherwise tag any 9-digit value failing
    SSN/EIN/ITIN.
  - `us_ptin`: Preparer Tax Identification Number. stdnum-backed.
    Literal `P` + 8 digits.
  - `us_rtn`: ABA Routing Transit Number. stdnum-backed; ABA weighted
    checksum.
  - `us_npi`: National Provider Identifier. Hand-rolled. Runs Luhn over
    the ISO 7812 issuer prefix `80840` followed by the 9 leading digits.
  - `us_dea`: DEA registration number. Hand-rolled checksum: last digit
    of `d1+d3+d5 + 2*(d2+d4+d6)` equals d7.
  - `us_mbi`: Medicare Beneficiary Identifier. Hand-rolled shape
    validator. Digits and letters sit at fixed positions; the letter
    alphabet drops S, L, O, I, B, and Z per CMS.
- **US Tier-2** detectors, opt-in (`feasibility="medium"`,
  `default_enabled=False`):
  - `us_phone`: North American Numbering Plan. Accepts the canonical
    `(NPA) NXX-XXXX` shape with optional `+1`/`1`/`001` country prefix
    and the usual separators (space, dot, dash, parens). Validator
    enforces 10 local digits, area code first digit in `[2-9]`, and
    exchange first digit in `[2-9]`.
  - `us_passport`: 1 letter + 8 digits. Shape-only (no checksum).
    Leading letter `P` is excluded to avoid colliding with `us_ptin`.
    The pre-2007 9-digit format is deliberately not matched because it
    overlaps with SSN/EIN/RTN compact forms.
- `scripts/gen_coverage.py` now recognizes `us` as United States.

### Fixed

- `docs/coverage.md` and `README.md` no longer claim `min_feasibility="medium"`
  enables opt-in detectors. `default_enabled=False` excludes them from the
  default set regardless of feasibility floor; the only way to enable an opt-in
  detector is by name (`Scrubber(detectors=[...])`).

## [0.1.0] - 2026-05-14

Initial public release.

### Added

#### Engine and public API

- Single-pass scan engine with longest-validated-match resolution: builds one
  combined alternation regex over all enabled detectors, runs `re.search` per
  candidate position, picks the longest detector match whose validator passes.
  Resolves the shadowing problem that arises when multiple detectors share an
  identical/subset pattern (e.g. `\d{11}` is shared by `be_bis`, `be_nn`,
  `gr_amka`, `hr_oib`, `it_partita_iva`, `pl_pesel`).
- `Scrubber`, `clean`, `scan`, `clean_json`, `scan_json`: public entry points.
- `Match` frozen dataclass: `name`, `token`, `start`, `end`, `value`, `valid`,
  `path` (populated by `scan_json`).
- `TokenMap` for stable token numbering: per-call by default, persistable
  across calls when passed via `token_map=`.
- Thread-safe lazy default scrubber for module-level `clean()` / `scan()`.
- Detector registry with sorted auto-discovery under
  `src/piigex/detectors/<iso2>/`.

#### Detectors: 72 across 24 regions (58 default-on, 14 opt-in)

Full per-detector list with feasibility and default-on/opt-in status in
[docs/coverage.md](docs/coverage.md).

- **International (intl):** `intl_iban`, `intl_bic`, `intl_eu_vat`,
  `intl_credit_card`, `intl_email`, `intl_ipv4`, `intl_ipv6`, `intl_mac`;
  plus `intl_phone_e164` (opt-in).
- **Spain (es):** `es_dni`, `es_nie`, `es_cif`, `es_nss`, `es_ccc`,
  `es_referencia_catastral`; plus `es_passport`, `es_matricula`, `es_phone`
  (opt-in).
- **Italy (it):** `it_codice_fiscale`, `it_partita_iva`; plus `it_phone`
  (opt-in).
- **France (fr):** `fr_nir`, `fr_nif`, `fr_siren`, `fr_siret`, `fr_tva`;
  plus `fr_cni`, `fr_phone` (opt-in).
- **Germany (de):** `de_idnr`, `de_vat`, `de_svnr`; plus `de_phone` (opt-in).
- **Portugal (pt):** `pt_nif`, `pt_cc`, `pt_niss`; plus `pt_passport`,
  `pt_phone` (opt-in).
- **Netherlands (nl):** `nl_bsn`, `nl_btw`; plus `nl_passport`, `nl_phone`
  (opt-in).
- **Belgium (be):** `be_nn`, `be_bis`, `be_vat`, `be_eid`; plus
  `be_ogm_vcs_delimited`, `be_phone` (opt-in).
- **Austria (at), Bulgaria (bg), Croatia (hr), Czech Republic (cz),
  Denmark (dk), Estonia (ee), Finland (fi), Greece (gr), Hungary (hu),
  Ireland (ie), Lithuania (lt), Poland (pl), Romania (ro), Sweden (se),
  Slovenia (si), Slovakia (sk):** structured tax IDs, social-security
  numbers, company registration codes, and similar, all stdnum-backed.

#### JSON / dict-aware scanning

- `Scrubber.clean_json(obj)` and `Scrubber.scan_json(obj)` walk nested dicts,
  lists, and tuples; scrub only string values; preserve keys, numbers,
  booleans, and structure.
- Top-level convenience functions `piigex.clean_json` and `piigex.scan_json`.
- `Match.path` is a dotted JSON path; dict keys containing `.`, `[`, or `]`
  are bracket-quoted.

#### Command-line interface

- `piigex scrub`: read stdin, write redacted output to stdout. With standard output
  closed and no `-o`, it exits 2 before reading input, and leaves any map alone.
- `piigex scan`: read stdin, write a JSON array of matches to stdout.
- Common flags: `--regions`, `--detectors`, `--exclude`, `--min-feasibility`,
  `--no-validate`, `--json`.
- `scrub`-only flags: `--stable-tokens`, `--token-format`.
- Runnable as `piigex` (entry point) or `python -m piigex`.

#### Project hygiene

- `py.typed` marker shipped in the wheel; the package is `mypy --strict`
  clean.
- pre-commit configuration: ruff (lint + format), mypy --strict.
- GitHub Actions CI: lint, typecheck, test matrix on Python 3.10-3.13.
- Coverage gate at 90% (current: ~96%).
- Documentation: API reference, CLI reference, extending guide, auto-generated
  coverage matrix.
- Examples: chatbot input filter, log scrubber, CSV column scrubber, JSON
  payload scrubber.
