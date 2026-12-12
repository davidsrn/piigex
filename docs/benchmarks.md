# Benchmarks

`scripts/bench.py` measures scan and clean throughput on a synthetic corpus.
It is not part of the package, and the test suite does not run it.

## Running it

From the repo root, with the package installed or `PYTHONPATH=src` set:

```
python scripts/bench.py                  # 10 MB corpus, 3 runs per case
python scripts/bench.py --mb 2 --runs 1  # quick check
python scripts/bench.py --corpus transcript --configs default,all,regions_us
python scripts/bench.py --adversarial-kb 200
python scripts/bench.py --profile        # cProfile top 10 of one Scrubber().scan
```

`--mb` sets the corpus size (1 MB is 1,000,000 characters) and `--runs` sets
the number of timed runs per case. Each case gets one untimed warm-up call on
the first 100,000 characters before the timed runs. The script prints a
markdown table with the best and the median MB/s for each case, then the number
of valid matches the default Scrubber found. `--profile` skips the timing and
prints the ten functions with the most own time during one `Scrubber().scan` of
the corpus.

By default the script times `clean()` for the default Scrubber, the default
Scrubber with `stable_tokens=True` and a Scrubber with every detector, plus
`scan()` for the default Scrubber. `--configs` replaces that list with
`clean()` for the named configs: `default`, `stable`, `all`, `regions_us`,
`prefer_us`, `validate_false` and `secrets`. `--adversarial-kb N` also times
every case on N KB of repeated `AB12 ` groups. Each group looks like the start
of an IBAN and fails the checksum, so the scan rejects a candidate at almost
every group and retries from the next character.

Both corpora are built from a fixed random seed, so every run sees the same
text, and every value in them is fictional.

- `--corpus mixed` (the default) mixes prose sentences, log lines with
  timestamps and request ids, and JSON-like lines. Each prose sentence, log
  line or JSON field has a 25 to 30% chance of carrying an identifier from a
  small fixed list: IBANs in compact and grouped form, email addresses, a
  Spanish DNI, test credit card numbers, and an IPv4 address. The script checks
  that the default Scrubber detects every sample before it starts timing.
- `--corpus transcript` is closer to an AI chat transcript: `User:` and
  `Assistant:` turns of prose with a few non-ASCII words, code lines, JSON
  lines, and lines of generated identifiers. These include IBANs that pass and
  fail the checksum, card numbers, Spanish DNIs, SSN-shaped numbers, IPv4 and
  IPv6 addresses, digit runs, phone numbers, dates, amounts and hex strings.
- `--corpus script` holds short lines in Japanese, Chinese, Korean, Thai, Russian
  and Arabic, some with a sample from the mixed list glued to the text. It holds no
  character the engine folds. `--corpus script_folded` is the same text with
  full-width punctuation, an ideographic space, or Thai or Arabic-Indic digits in a
  fifth of the lines, so the engine runs both scans on it, as on the French corpus.
- `--corpus french` is French prose with a no-break space before `:`, `;`, `?` and
  `!` and inside guillemets, narrow no-break spaces in amounts, and IBANs and card
  numbers whose groups are split by no-break spaces. Almost every line holds a
  character that folds, so the engine runs both the folded scan and the scan of the
  original text on it.

## Results

### 10 MB corpus (last measured on 0.9.0)

Measured on 2026-12-10 on a slow Windows 11 virtual machine, Python 3.13.
`python scripts/bench.py` was run three times with its default settings: the 10 MB
mixed corpus of 64,465 lines, 3 timed runs per case.
Each run column is that run's median MB/s, and the last column is the median of
the three. The default Scrubber has 93 detectors and finds 43,182 valid matches
in the corpus. With every detector on there are 127. These figures include tolerant
matching and the precision rules.

| Case | Run 1 | Run 2 | Run 3 | Median MB/s |
|---|---:|---:|---:|---:|
| `Scrubber().clean` (93 detectors) | 3.40 | 3.45 | 3.51 | 3.45 |
| `Scrubber(stable_tokens=True).clean` | 2.86 | 3.20 | 3.23 | 3.20 |
| `Scrubber(detectors=<all>).clean` (127 detectors) | 1.85 | 1.84 | 1.84 | 1.84 |
| `Scrubber().scan` | 3.52 | 3.51 | 3.55 | 3.52 |

### After the engine speed-up, 2 MB (older run)

Measured on 2026-12-09 on a dev laptop, Windows 11, Python 3.13, with other
test runs sharing the machine.
`--mb 2 --runs 5` on the mixed corpus: 12,860 lines, five runs per case. The
default Scrubber finds 7,111 valid matches in it, the same as before the
speed-up.

| Case | Best MB/s | Median MB/s | Best time (s) |
|---|---:|---:|---:|
| `Scrubber().clean` (81 detectors) | 4.44 | 4.20 | 0.45 |
| `Scrubber(stable_tokens=True).clean` | 3.64 | 3.43 | 0.55 |
| `Scrubber(detectors=<all>).clean` (114 detectors) | 1.96 | 1.82 | 1.02 |
| `Scrubber().scan` | 4.49 | 3.64 | 0.45 |

`--mb 2 --runs 5 --corpus transcript --adversarial-kb 200` with every config
gave these medians in MB/s:

| Config | Transcript, 2 MB | `AB12 ` x 200 KB |
|---|---:|---:|
| `default` | 1.53 | 0.23 |
| `all` | 1.13 | 0.23 |
| `regions_us` | 9.01 | 8.00 |
| `prefer_us` | 1.70 | 0.22 |
| `validate_false` | 1.97 | 0.90 |
| `secrets` | 1.70 | 2.65 |

The transcript corpus is slower than the mixed one because it holds many more
distinct identifiers, and each one costs a validator call. The old engine ran
the default config at about 0.1 MB/s on this corpus and at 0.02 MB/s on the
`AB12 ` text.

### Before the engine speed-up, 2 MB (older run)

Measured earlier on 2026-12-09 at commit `779f976`, with `--mb 2 --runs 1`: the
same 2 MB mixed corpus and one run per case. The default Scrubber found 7,111
valid matches.

| Case | Best MB/s | Median MB/s | Best time (s) |
|---|---:|---:|---:|
| `Scrubber().clean` (81 detectors) | 0.12 | 0.12 | 17.23 |
| `Scrubber(stable_tokens=True).clean` | 0.14 | 0.14 | 14.44 |
| `Scrubber(detectors=<all>).clean` (114 detectors) | 0.08 | 0.08 | 26.57 |
| `Scrubber().scan` | 0.08 | 0.08 | 24.42 |

With one run per case these numbers are noisy. `Scrubber().scan` cannot really
be slower than `Scrubber().clean`, which calls it, so read the spread between
the four rows as noise of about a factor of 1.5.

### Earlier tree, 10 MB (older run)

Measured earlier the same day with the default settings: a 10 MB corpus of
64,465 lines and 3 runs per case. At that point the tree had 73 default
detectors and 91 in total. Since then the `pl_regon` boundary fix, 11 new
country detectors, 12 opt-in secrets detectors and the engine fix that retries
after an invalid candidate have landed.

| Case | Best MB/s | Median MB/s | Best time (s) |
|---|---:|---:|---:|
| `Scrubber().clean` (73 detectors) | 0.15 | 0.14 | 66.87 |
| `Scrubber(stable_tokens=True).clean` | 0.17 | 0.14 | 59.63 |
| `Scrubber(detectors=<all>).clean` (91 detectors) | 0.11 | 0.11 | 89.29 |
| `Scrubber().scan` | 0.15 | 0.13 | 67.47 |

`clean` costs about the same as `scan` because `clean` calls `scan` and the
token substitution afterwards is cheap. A full 10 MB run with 3 runs per case
took about 15 minutes.

## Where the time goes

Before the speed-up, `python scripts/bench.py --profile` showed 85% of the time
inside one combined regex of every detector pattern. Most patterns open with a
lookbehind, which stops the regex engine from skipping ahead, so every pattern
was tried at almost every character.

The engine now derives a cheap entry condition for each pattern from its parse
tree and searches short lane regexes that the regex engine can skip through.
On the 2 MB mixed corpus, `--profile` now spends about half of the 0.75 s scan
in those lane searches, 15% matching the detectors at the positions found, and
most of the rest in the Python loop around them. Validators are cheap on this
corpus because it repeats a small set of values, and each distinct value is
checked once per scan. On the transcript corpus, with many distinct values,
the stdnum validators take about a third of the time. With every detector
enabled, the value-group pass for `secrets_assignment` takes a large share.
That pass still searches the whole text on its own.
