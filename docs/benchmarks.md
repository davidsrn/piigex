# Benchmarks

`scripts/bench.py` measures scan and clean throughput on a synthetic corpus.
It is not part of the package, and the test suite does not run it.

## Running it

From the repo root, with the package installed or `PYTHONPATH=src` set:

```
python scripts/bench.py                  # 10 MB corpus, 3 runs per case
python scripts/bench.py --mb 2 --runs 1  # quick check
python scripts/bench.py --profile        # cProfile top 10 of one Scrubber().scan
```

`--mb` sets the corpus size (1 MB is 1,000,000 bytes) and `--runs` sets the
number of timed runs per case. The script prints a markdown table with the best
and the median MB/s for each case, then the number of valid matches the default
Scrubber found. `--profile` skips the timing and prints the ten functions with
the most own time during one `Scrubber().scan` of the corpus.

The corpus is built from a fixed random seed, so every run sees the same text.
It mixes prose sentences, log lines with timestamps and request ids, and
JSON-like lines. Each prose sentence, log line or JSON field has a 25 to 30%
chance of carrying an identifier from a small fixed list: IBANs in compact and
grouped form, email addresses, a Spanish DNI, test credit card numbers, and an
IPv4 address. The script checks that the default Scrubber detects every sample
before it starts timing.

## Results

An engine speed-up (plan item M2.6) is in progress and will change these
numbers.

### Current tree, 2 MB

Measured on 2026-12-09 on a dev laptop, Windows 11, Python 3.13, with
`--mb 2 --runs 1`: a 2 MB corpus of 12,860 lines and one run per case. The
default Scrubber finds 7,111 valid matches in it.

| Case | Best MB/s | Median MB/s | Best time (s) |
|---|---:|---:|---:|
| `Scrubber().clean` (81 detectors) | 0.12 | 0.12 | 17.23 |
| `Scrubber(stable_tokens=True).clean` | 0.14 | 0.14 | 14.44 |
| `Scrubber(detectors=<all>).clean` (114 detectors) | 0.08 | 0.08 | 26.57 |
| `Scrubber().scan` | 0.08 | 0.08 | 24.42 |

Other test runs were sharing the laptop, and with one run per case the
numbers are noisy. `Scrubber().scan` cannot really be slower than
`Scrubber().clean`, which calls it, so read the spread between the four rows
as noise of about a factor of 1.5.

### Earlier tree, 10 MB (history)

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

`python scripts/bench.py --profile` on the 10 MB corpus, run on the earlier
tree, shows that 85% of the time is spent inside the combined regex search.
Re-matching each detector at a candidate position takes about 4%, and the
validators and the Python loop take most of the rest. Throughput therefore
depends on how many detectors are enabled much more than on how many
identifiers the text contains, which is why enabling every detector is slower
than the default set.
