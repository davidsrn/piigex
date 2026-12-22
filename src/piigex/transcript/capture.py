from __future__ import annotations

import bisect
import csv
import getpass
import heapq
import re
import socket
import subprocess
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from functools import lru_cache, partial
from typing import Literal

from piigex.transcript import _packs
from piigex.transcript import lexicon as lx
from piigex.transcript.segments import Segment

Strength = Literal["seed", "strong", "weak", "confirm"]
Order = tuple[int, int, int]
ContextKind = Literal["user", "host", "remote"]

NAME_KEYS = frozenset(
    {
        "full_name",
        "display_name",
        "author_name",
        "user_name",
        "sender_name",
        "given_name",
        "family_name",
    }
)
NAME_PARENT_KEYS = frozenset({"author", "user", "sender", "account", "owner", "creator"})

_CAMEL_PREFIXES = frozenset({"mc", "mac", "de", "di", "da", "du", "la", "le", "van", "von"})


@dataclass(frozen=True)
class NameCandidate:
    tokens: tuple[str, ...]
    words: tuple[str, ...]
    strength: Strength
    order: Order
    rule: str
    cap_common: bool = False
    packs: frozenset[str] = frozenset()
    # Words as written before a TR case suffix was cut ("Yılmaz'dır"); each one is also
    # registered as a variant of the person.
    uncut: tuple[str, ...] = ()
    # For an existing cue whose name had a suffix cut: the tokens and words the cue gave
    # before the cut. The registry keeps every variant of that name too.
    raw_tokens: tuple[str, ...] = ()
    raw_words: tuple[str, ...] = ()
    # Set by an identity anchor whose name was written with initials or reordered: raw_tokens
    # then hold the stretch as written and raw_words the name words.
    written: bool = False

    @property
    def name(self) -> str:
        return " ".join(self.tokens)


@dataclass(frozen=True)
class AccountCandidate:
    value: str
    order: Order
    rule: str
    tail: str = ""


@dataclass(frozen=True)
class HostCandidate:
    value: str
    order: Order
    always_spread: bool
    rule: str


@dataclass(frozen=True)
class MailboxCandidate:
    first: str
    last: str
    order: Order


@dataclass(frozen=True)
class ContextHit:
    kind: ContextKind
    value: str
    start: int
    end: int
    register: bool = True
    tail: str = ""
    encoded: bool = False
    soft: bool = False


@dataclass
class Captures:
    names: list[NameCandidate] = field(default_factory=list)
    accounts: list[AccountCandidate] = field(default_factory=list)
    hosts: list[HostCandidate] = field(default_factory=list)
    remotes: list[AccountCandidate] = field(default_factory=list)
    mailboxes: list[MailboxCandidate] = field(default_factory=list)
    capitalized: frozenset[str] = frozenset()
    # The spellings seen for each key in `capitalized`, in the order first seen, with how
    # often each was seen (see Spellings). A mailbox person takes its spelling from them.
    written: dict[str, dict[str, int]] = field(default_factory=dict)


@dataclass(frozen=True)
class SelfIdentity:
    git_name: str | None
    account: str | None
    host: str | None
    notes: tuple[str, ...] = ()


def read_self_identity() -> SelfIdentity:
    notes: list[str] = []
    git_name: str | None = None
    try:
        proc = subprocess.run(
            ["git", "config", "user.name"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        notes.append("self: git is not available, git user name skipped")
    else:
        value = (proc.stdout or "").strip()
        if proc.returncode == 0 and value:
            git_name = value
        else:
            notes.append("self: git user name is not set")
    account: str | None = None
    try:
        account = getpass.getuser() or None
    except Exception:
        notes.append("self: OS account name could not be read")
    host: str | None = None
    try:
        host = socket.gethostname() or None
    except OSError:
        notes.append("self: host name could not be read")
    return SelfIdentity(git_name, account, host, tuple(notes))


# --- cue packs -------------------------------------------------------------------------------
# Pack word sets apply only to candidates from a pack cue (see _Scope) and to persons found
# only through pack cues (registry.Person.common_like). The global lexicon never sees them.


def _keys(words: Iterable[str]) -> frozenset[str]:
    return frozenset(lx.key(w) for w in words)


@dataclass(frozen=True, eq=False)
class PackWords:
    code: str
    hard: frozenset[str]
    dates: frozenset[str]
    calendar: frozenset[str]
    common: frozenset[str]
    ambiguous: frozenset[str]
    starters: frozenset[str]


def _cue_words(pack: _packs.Pack) -> list[str]:
    phrases = pack.strong + pack.weak + pack.salutations + pack.signoffs + pack.honorifics
    return [w.rstrip(".") for p in phrases for w in p.split()]


def pack_words(pack: _packs.Pack) -> PackWords:
    dates = _keys(pack.weekdays + pack.months)
    calendar = dates | _keys(pack.nationalities)
    return PackWords(
        pack.code,
        calendar | _keys(pack.hard),
        dates,
        calendar,
        _keys(pack.common) | _keys(_cue_words(pack)),
        _keys(pack.ambiguous),
        _keys(pack.starters),
    )


_PACKS: tuple[PackWords, ...] = tuple(pack_words(p) for p in _packs.PACKS)


def _cue_key(phrase: str) -> str:
    return lx.key(" ".join(phrase.split()))


def _cue_table() -> dict[tuple[str, str], frozenset[str]]:
    table: dict[tuple[str, str], set[str]] = {}
    for p in _packs.PACKS:
        for kind in ("strong", "weak", "salutations", "signoffs", "honorifics"):
            for phrase in getattr(p, kind):
                table.setdefault((kind, _cue_key(phrase)), set()).add(p.code)
    return {k: frozenset(v) for k, v in table.items()}


_PACK_CUES = _cue_table()
_ANCHORED = _keys(a for p in _packs.PACKS for a in p.anchored)
_MULTI = _keys(m for p in _packs.PACKS for m in p.multi)


def _honorific_tokens() -> dict[str, frozenset[str]]:
    table: dict[str, set[str]] = {}
    for p in _packs.PACKS:
        for h in p.honorifics:
            table.setdefault(h.rstrip("."), set()).add(p.code)
    return {k: frozenset(v) for k, v in table.items()}


_HONORIFIC_TOKENS = _honorific_tokens()


@dataclass(frozen=True, eq=False)
class _Scope:
    codes: frozenset[str]
    hard: frozenset[str]
    dates: frozenset[str]
    calendar: frozenset[str]
    common: frozenset[str]
    starters: frozenset[str]
    suffixes: bool

    def is_hard(self, word: str) -> bool:
        return lx.key(word) in self.hard

    def is_common(self, word: str) -> bool:
        return lx.key(word) in self.common


def _union(sets: Iterable[frozenset[str]]) -> frozenset[str]:
    out: set[str] = set()
    for s in sets:
        out |= s
    return frozenset(out)


@lru_cache(maxsize=512)
def _scope_for(packs: tuple[PackWords, ...], codes: frozenset[str], cue: str) -> _Scope | None:
    own = [p for p in packs if p.code in codes]
    if not own:
        return None
    # A cue that is also an ordinary word of another pack's language (DA "tak" is PL "yes")
    # adds that pack's hard and common words to the checks.
    extra = [p for p in packs if p.code not in codes and (cue in p.common or cue in p.hard)]
    both = own + extra
    ambiguous = _union(p.ambiguous for p in both)
    return _Scope(
        frozenset(p.code for p in own),
        _union(p.hard for p in both),
        _union(p.dates for p in both),
        _union(p.calendar for p in both),
        _union(p.common for p in both) - ambiguous,
        _union(p.starters for p in own),
        any(p.code == "tr" for p in own),
    )


def _scope(kind: str, phrase: str) -> _Scope | None:
    packs = _PACKS
    if not packs:
        return None
    cue = _cue_key(phrase)
    codes = _PACK_CUES.get((kind, cue))
    return None if codes is None else _scope_for(packs, codes, cue)


def pack_keys(codes: frozenset[str]) -> frozenset[str]:
    return _pack_keys(_PACKS, codes)


@lru_cache(maxsize=256)
def _pack_keys(packs: tuple[PackWords, ...], codes: frozenset[str]) -> frozenset[str]:
    return _union(p.hard | p.common | p.ambiguous for p in packs if p.code in codes)


# --- name shape -----------------------------------------------------------------------------

_WORD = re.compile(r"[^\W\d_](?:[^\W\d_]|['’-](?=[^\W\d_])){0,63}")


def _is_camel(word: str) -> bool:
    for i in range(len(word) - 1):
        if word[i].islower() and word[i + 1].isupper():
            return word[: i + 1].casefold() not in _CAMEL_PREFIXES
    return False


_CONTRACTION = re.compile(r"['’](?:m|d|s|t|ll|ve|re)\Z")


def is_name_word(word: str, *, strict: bool) -> bool:
    if len(word) < 2 or not word[0].isupper() or _CONTRACTION.search(word):
        return False
    return not (strict and (word.isupper() or _is_camel(word)))


def read_tokens(text: str, pos: int, limit: int = 8) -> list[tuple[str, int, int]]:
    out: list[tuple[str, int, int]] = []
    n = len(text)
    while len(out) < limit:
        m = _WORD.match(text, pos)
        if m is None:
            break
        end = m.end()
        if end < n and text[end].isalnum():
            break
        word = m.group()
        possessive = len(word) > 3 and word[-2] in "'’" and word[-1] in "sS"
        if possessive:
            word = word[:-2]
            end -= 2
        out.append((word, m.start(), end))
        if possessive:
            break
        q = end
        while q < n and q - end < 3 and text[q] in " \t":
            q += 1
        if q == end or q >= n or text[q] in " \t":
            break
        pos = q
    return out


@dataclass(frozen=True)
class ParsedName:
    tokens: tuple[str, ...]
    words: tuple[str, ...]
    end: int
    cuts: tuple[int, ...] = ()
    ends: tuple[int, ...] = ()
    uncut: tuple[str, ...] = ()

    def prefixes(self) -> Iterator[ParsedName]:
        for k in range(len(self.words), 0, -1):
            if not self.cuts:
                yield self
                return
            yield ParsedName(
                self.tokens[: self.cuts[k - 1]],
                self.words[:k],
                self.ends[k - 1],
                self.cuts[:k],
                self.ends[:k],
                tuple(u for u in self.uncut if cut_suffix(u) in self.words[:k]),
            )


_INTRO_PARTICLES = lx.PARTICLES | {"y", "e"}
_INTRO_STOP = frozenset({"i", "is", "am", "and", "but", "or", "the"})
_STARTER_WORDS = (
    "i is am are and but or the this that these those just not only really very so then "
    "also thanks thank hi hello hey today tomorrow yesterday here there now please yes no "
    "ok okay well we you it my our your let can could will would should what when where "
    "why how "
    "soy es estoy pero hola gracias hoy aquí ahora "
    "je et mais bonjour merci salut ici oui non "
    "ich und aber hallo danke heute hier ja nein bitte "
    "sono ciao grazie oggi qui "
    "sou mas olá oi obrigado obrigada hoje aqui "
    "ik en maar hoi dank bedankt vandaag"
)
_SENTENCE_STARTERS = frozenset(lx.key(w) for w in _STARTER_WORDS.split())
_CLAUSE_TEXT = (
    "i is am are and but or the this that these those we you it my our your "
    "soy es estoy pero je et mais ich und aber sono sou mas ik en maar"
)
_CLAUSE_WORDS = frozenset(lx.key(w) for w in _CLAUSE_TEXT.split())
# Label words that are also surnames ("Bruker" is a German one) do not end a name after a cue.
_LABEL_SURNAMES = frozenset({"pro", "con", "bruker", "bruger"})
_NAME_STARTERS = frozenset(k for k in _SENTENCE_STARTERS if k in lx.AMBIGUOUS_NAMES) | {"can"}


def _label_stop(word: str) -> bool:
    return lx.is_label_stop(word) and lx.key(word) not in _LABEL_SURNAMES


def _weak_single(word: str) -> bool:
    return lx.is_common(word) and lx.key(word) not in lx.AMBIGUOUS_NAMES


def _name_follows(
    toks: Sequence[tuple[str, int, int]],
    i: int,
    *,
    strict: bool,
    uncommon: bool = False,
    scope: _Scope | None = None,
) -> bool:
    if lx.key(toks[i][0]) in _CLAUSE_WORDS or i + 1 >= len(toks):
        return False
    nxt = toks[i + 1][0]
    return (
        is_name_word(nxt, strict=strict)
        and lx.key(nxt) not in _SENTENCE_STARTERS
        and not _label_stop(nxt)
        and not lx.is_function_word(nxt)
        and not (uncommon and (lx.is_hard_stop(nxt) or _plain_common(nxt)))
        and not (
            scope is not None
            and (
                lx.key(nxt) in scope.starters
                or (uncommon and (scope.is_hard(nxt) or scope.is_common(nxt)))
            )
        )
    )


def _cuts_intro(
    toks: Sequence[tuple[str, int, int]],
    i: int,
    words: Sequence[str],
    *,
    strict: bool,
    scope: _Scope | None = None,
) -> bool:
    if _cuts_global(toks, i, words, strict=strict):
        return True
    if scope is None:
        return False
    word = toks[i][0]
    if lx.key(word) in scope.starters:
        return True
    if not scope.is_hard(word) or _name_follows(toks, i, strict=strict, uncommon=True, scope=scope):
        return False
    last = i + 1 >= len(toks) or not is_name_word(toks[i + 1][0], strict=strict)
    return strict or len(words) != 1 or not last


def _cuts_global(
    toks: Sequence[tuple[str, int, int]], i: int, words: Sequence[str], *, strict: bool
) -> bool:
    word = toks[i][0]
    k = lx.key(word)
    if k in _SENTENCE_STARTERS:
        if k not in _NAME_STARTERS or len(words) >= 2:
            return True
        second = _weak_single(words[0])
        return not second and not _name_follows(toks, i, strict=strict)
    if _label_stop(word):
        return True
    if not lx.is_hard_stop(word) or _name_follows(toks, i, strict=strict, uncommon=True):
        return False
    # strict is False only for strong intros: there a hard-stop word right after a single
    # first name, at the end of the name, is the surname (my name is Ana Mayo).
    last = i + 1 >= len(toks) or not is_name_word(toks[i + 1][0], strict=strict)
    return strict or len(words) != 1 or not last


def parse_name(
    toks: Sequence[tuple[str, int, int]],
    *,
    strict: bool,
    stop_function: bool = False,
    stop_starters: bool = False,
    max_words: int | None = None,
    particles: frozenset[str] = lx.PARTICLES,
    scope: _Scope | None = None,
) -> ParsedName | None:
    used: list[str] = []
    words: list[str] = []
    pending: list[str] = []
    cuts: list[int] = []
    ends: list[int] = []
    end = -1
    for i, (word, _start, wend) in enumerate(toks):
        folded = word.casefold()
        if words and folded in particles and len(pending) < 3:
            pending.append(word)
            continue
        if max_words is not None and len(words) >= max_words:
            break
        if is_name_word(word, strict=strict):
            if stop_function and not words and (folded in _INTRO_STOP or lx.is_function_word(word)):
                break
            if stop_starters and words and _cuts_intro(toks, i, words, strict=strict, scope=scope):
                break
            used.extend(pending)
            pending = []
            used.append(word)
            words.append(word)
            cuts.append(len(used))
            ends.append(wend)
            end = wend
            continue
        break
    if not words:
        return None
    return ParsedName(tuple(used), tuple(words), end, tuple(cuts), tuple(ends))


def _uncommon_name(word: str, scope: _Scope | None = None) -> bool:
    if (
        lx.is_common_like(word)
        or lx.is_stop(word)
        or lx.is_hard_stop(word)
        or lx.key(word) in _SENTENCE_STARTERS
    ):
        return False
    if scope is None:
        return True
    k = lx.key(word)
    return not (k in scope.hard or k in scope.common or k in scope.starters)


def _calendar_first(words: Sequence[str], scope: _Scope | None = None) -> bool:
    if len(words) < 2:
        return False
    if scope is None:
        return lx.is_calendar(words[0]) and _uncommon_name(words[1])
    calendar = lx.is_calendar(words[0]) or lx.key(words[0]) in scope.calendar
    return calendar and _uncommon_name(words[1], scope)


def _calendar_middle(words: Sequence[str], i: int, scope: _Scope | None = None) -> bool:
    if scope is None:
        return 0 < i < len(words) - 1 and lx.is_date_word(words[i]) and _uncommon_name(words[i + 1])
    date = lx.is_date_word(words[i]) or lx.key(words[i]) in scope.dates
    return 0 < i < len(words) - 1 and date and _uncommon_name(words[i + 1], scope)


def acceptable(
    words: Sequence[str],
    *,
    lexicon: bool,
    plurals: bool = False,
    max_words: int = 4,
    hard_first: bool = False,
    hard_middle: bool = False,
    scope: _Scope | None = None,
) -> bool:
    if not 1 <= len(words) <= max_words:
        return False
    skip_first = hard_first and _calendar_first(words)
    if (not skip_first and lx.is_stop(words[0])) or lx.is_stop(" ".join(words)):
        return False
    if not skip_first and lx.is_hard_stop(words[0]):
        return False
    for i in range(1, len(words) if lexicon else 0):
        if lx.is_hard_stop(words[i]) and not (hard_middle and _calendar_middle(words, i)):
            return False
    common = lx.is_common_like if plurals else lx.is_common
    if lexicon and any(common(w) for w in words):
        return False
    return scope is None or _pack_acceptable(
        words, scope, lexicon=lexicon, hard_first=hard_first, hard_middle=hard_middle
    )


# The pack checks run after the global ones and can only reject more. A strong cue (lexicon
# False) is checked against the pack's hard words in the first position only, like the global
# hard stops; other cues are also checked against the pack's common words.
def _pack_acceptable(
    words: Sequence[str], scope: _Scope, *, lexicon: bool, hard_first: bool, hard_middle: bool
) -> bool:
    skip_first = hard_first and _calendar_first(words, scope)
    if not skip_first and scope.is_hard(words[0]):
        return False
    for i in range(1, len(words) if lexicon else 0):
        if scope.is_hard(words[i]) and not (hard_middle and _calendar_middle(words, i, scope)):
            return False
    return not (lexicon and any(scope.is_common(w) for w in words))


def full_name(text: str, *, strict: bool) -> ParsedName | None:
    stripped = text.strip()
    if not stripped or len(stripped) > 120:
        return None
    toks = read_tokens(stripped, 0)
    parsed = parse_name(toks, strict=strict)
    if parsed is None or parsed.end != len(stripped):
        return None
    if len(parsed.tokens) != len(toks):
        return None
    return parsed


# --- conversational cue patterns ------------------------------------------------------------


def _cues(phrases: Iterable[str]) -> str:
    parts = sorted(phrases, key=lambda p: (-len(p), p))
    return "|".join(re.escape(p).replace(r"\ ", "[ \\t]") for p in parts)


STRONG_PHRASES = (
    "my name is",
    "call me",
    "me llamo",
    "mi nombre es",
    "je m'appelle",
    "je m’appelle",
    "mon nom est",
    "mon prénom est",
    "ich heiße",
    "ich heisse",
    "mein name ist",
    "mi chiamo",
    "il mio nome è",
    "meu nome é",
    "me chamo",
    "chamo-me",
    "mijn naam is",
    "ik heet",
)

WEAK_PHRASES = (
    "i'm",
    "i’m",
    "i am",
    "soy",
    "je suis",
    "ich bin",
    "sono",
    "sou",
    "ik ben",
)

SALUTATION_PHRASES = (
    "thank you",
    "thanks",
    "hello",
    "hey",
    "hi",
    "dear",
    "hola",
    "estimado",
    "estimada",
    "gracias",
    "bonjour",
    "salut",
    "cher",
    "chère",
    "merci",
    "hallo",
    "lieber",
    "liebe",
    "danke",
    "ciao",
    "caro",
    "cara",
    "gentile",
    "grazie",
    "olá",
    "oi",
    "obrigado",
    "obrigada",
    "beste",
    "hoi",
    "bedankt",
)

CLOSING_PHRASES = (
    "regards",
    "best",
    "best regards",
    "kind regards",
    "cheers",
    "thanks",
    "saludos",
    "un saludo",
    "atentamente",
    "cordialement",
    "bien à vous",
    "mit freundlichen grüßen",
    "mit freundlichen grüssen",
    "viele grüße",
    "viele grüsse",
    "lg",
    "cordiali saluti",
    "saluti",
    "atenciosamente",
    "abraços",
    "met vriendelijke groet",
    "groeten",
)


STRONG_INTRO = re.compile(r"(?<![^\W_])(?i:" + _cues(STRONG_PHRASES) + r")[ \t]{1,3}")

WEAK_INTRO = re.compile(r"(?<![^\W_])(?i:" + _cues(WEAK_PHRASES) + r")[ \t]{1,3}")

# The existing honorifics. HONORIFIC and _TITLE_WORDS are both built from these lists.
_TITLES_COMPOUND = ("Sig.ra", "Dott.ssa")
_TITLES_DOT = ("Srta", "Sra", "Sr", "Sig", "Dott", "Dhr", "Mevr")
_TITLES_OPT_DOT = ("Mrs", "Mr", "Ms", "Miss", "Dr", "Prof")
_TITLES_BARE = ("Doña", "Mme", "Mlle", "Herr", "Frau")

HONORIFIC = re.compile(
    r"(?<![^\W_])(?:"
    + "|".join(re.escape(t) for t in _TITLES_COMPOUND)
    + "|(?:"
    + "|".join(_TITLES_DOT)
    + r")\."
    + "|(?:"
    + "|".join(_TITLES_OPT_DOT)
    + r")\.?|"
    + "|".join(_TITLES_BARE)
    + r")[ \t]{1,3}"
)

# Titles of every pack and of the existing honorifics as read_tokens gives them, without the
# dot. A title in _TITLES_NEED_DOT counts only where the text has the dot after it.
_TITLES_NEED_DOT = frozenset(_TITLES_DOT) | frozenset(
    h[:-1] for p in _packs.PACKS for h in p.honorifics if h.endswith(".")
)
_TITLE_WORDS = (
    frozenset(_HONORIFIC_TOKENS)
    | frozenset(t.split(".")[0] for t in _TITLES_COMPOUND)
    | frozenset(_TITLES_OPT_DOT + _TITLES_BARE)
    | _TITLES_NEED_DOT
)

SALUTATION = re.compile(
    r"^[ \t]{0,8}(?i:" + _cues(SALUTATION_PHRASES) + r")(?:[ \t]{0,3},)?[ \t]{1,3}",
    re.MULTILINE,
)

CLOSINGS = frozenset(lx.key(p) for p in CLOSING_PHRASES)


def _pack_phrases(kind: str, *, lower: bool = False) -> list[str]:
    phrases = {phrase for p in _packs.PACKS for phrase in getattr(p, kind)}
    return sorted({p.lower() for p in phrases} if lower else phrases)


_Trie = dict[str, "_Trie"]


# The phrases as a character trie ("j(?:ag[ \t]heter|eg[ \t]he(?:dder|ter))"), so each
# position is tested against one branch per letter instead of every phrase in turn. Like
# _cues, a space matches a space or a tab, and a longer phrase is tried before its prefix.
def _trie_cues(phrases: Iterable[str]) -> str:
    trie: _Trie = {}
    for phrase in phrases:
        node = trie
        for ch in phrase:
            node = node.setdefault(ch, {})
        node[""] = {}
    return _trie_re(trie)


def _trie_re(node: _Trie) -> str:
    alts = [
        ("[ \\t]" if ch == " " else re.escape(ch)) + _trie_re(node[ch]) for ch in sorted(node) if ch
    ]
    end = "" in node
    if not alts or (len(alts) == 1 and not end):
        return "".join(alts)
    return "(?:" + "|".join(alts) + ("|" if end else "") + ")"


# Pack cues get their own patterns, so the existing cue patterns above keep their exact
# sources and candidates. The "c" group holds the matched phrase, which maps to its packs.
# The intro patterns run over the lowered text (_lowered) and the left word bound is checked
# in _bounded: a pattern that starts with plain literals lets the regex engine skip ahead to
# the next possible first letter, which keeps the extra scans cheap on long transcripts.
PACK_STRONG = re.compile(
    r"(?P<c>" + _trie_cues(_pack_phrases("strong", lower=True)) + r")[ \t]{1,3}"
)
PACK_WEAK = re.compile(r"(?P<c>" + _trie_cues(_pack_phrases("weak", lower=True)) + r")[ \t]{1,3}")
PACK_HONORIFIC = re.compile(r"(?P<c>" + _trie_cues(_pack_phrases("honorifics")) + r")[ \t]{1,3}")
PACK_SALUTATION = re.compile(
    r"^[ \t]{0,8}(?i:(?P<c>"
    + _trie_cues(_pack_phrases("salutations"))
    + r"))(?:[ \t]{0,3},)?[ \t]{1,3}",
    re.MULTILINE,
)
# After a greeting of a pack with greeting titles (pl, cs), a title and one surname name the
# surname alone: "Cześć Pani Kowalska," registers "Kowalska" and the title stays in clear.
_GREETING_TITLE = re.compile(
    r"(?i:"
    + "|".join(
        re.escape(t)
        for t in sorted(
            {t for p in _packs.PACKS for t in p.greeting_titles}, key=lambda t: (-len(t), t)
        )
    )
    + r")[ \t]{1,3}"
)
_TITLED_PACKS = frozenset(p.code for p in _packs.PACKS if p.greeting_titles)
_TITLE_STOPS = frozenset(lx.key(w) for p in _packs.PACKS for w in p.title_stops)
_TR_SUFFIX = re.compile(r"(?<=[^\W\d_]{2})['’][^\W\d_]{1,9}\Z")


LABEL_TIMESTAMP = re.compile(r"\[[0-9][0-9:.APMapm ]{0,20}\][ \t]{0,3}")
LABEL_BOLD = re.compile(r"\*\*([^*:\n]{1,60}):\*\*")
LABEL_HEADING = re.compile(r"#{1,6}[ \t]{1,3}([^\n#]{1,60})$")
LABEL_COLON = re.compile(r"([^:\n]{1,60}):(?:[ \t]|$)")
# A speaker label that a greeting may follow on its line ("User: Dear Ion Popescu,"): one
# to three words of letters, ".", "'" or "-" that start with a letter, the last of which
# may be one to three digits after a word ("Speaker 1").
_LABEL_WORD = r"[^\W\d_](?:[^\W\d_]|[.'’-])*"
LABEL_WORDS = re.compile(
    _LABEL_WORD + r"(?:[ \t]+" + _LABEL_WORD + r")?(?:[ \t]+(?:" + _LABEL_WORD + r"|[0-9]{1,3}))?"
)
# The greeting readers at the end of such a label: the same patterns without the "^",
# which with MULTILINE does not match at a position in the middle of a line.
LABEL_SALUTATION = re.compile(SALUTATION.pattern.removeprefix("^"))
LABEL_PACK_SALUTATION = re.compile(PACK_SALUTATION.pattern.removeprefix("^"))

GIT_IDENTITY = re.compile(
    r"^[ \t]{0,8}(?i:author|co-authored-by|signed-off-by|committer):[ \t]{0,12}([^<\n]{1,100})<",
    re.MULTILINE,
)
GIT_CONFIG = re.compile(
    r"git[ \t]{1,3}config(?:[ \t]{1,3}--(?:global|local|system))?[ \t]{1,3}user\.name[ \t]{1,3}"
    r"(?:\"([^\"\n]{1,100})\"|'([^'\n]{1,100})'|([^\s\"'][^\n]{0,99}))"
)
GIT_SECTION = re.compile(r"[ \t]{0,8}\[([A-Za-z]{1,20})\][ \t]{0,8}")
GIT_SECTION_NAME = re.compile(r"[ \t]{0,8}name[ \t]{0,4}=[ \t]{0,4}([^\n]{1,100})")

MAILBOX = re.compile(r"(?<![\w.+-])([^\W\d_]{2,30})[._-]([^\W\d_]{2,30})@")
_EMAILISH = re.compile(r"[\w.+-]{1,64}@[\w.-]{1,255}")
_ANY_WORD = re.compile(r"(?<![^\W_])[^\W\d_]{2,64}(?![^\W_])")

# --- account and host patterns --------------------------------------------------------------

_UCHARS = r"[^\s\\/:*?\"<>|%,;'`(){}\[\]]"
# Terminal escape sequences in raw or literal form. registry._LEFT holds the matching
# lookbehind boundaries; keep the two in step when adding a sequence.
_ESC = r"(?:\x1b|\\u001[bB]|\\x1[bB]|\\e|\\033)"
_TEXT_BEL = r"\\(?:x07|a|u0007|007)"
_BEL = r"(?:\x07|" + _TEXT_BEL + ")"
# An OSC body ends at the first raw BEL, or at the first backslash when that starts a BEL
# escape, so each sequence has at most two ways to end.
_OSC = r"\](?:[^\x07\n]{0,200}\x07|[^\x07\\\n]{0,200}" + _TEXT_BEL + ")"
_CSI = r"(?:" + _ESC + r"(?:\[[0-9;?]{0,16}[@-~]|" + _OSC + r"|[()][AB0-2]|[0-9=>]))"
_PFX = r"^[ \t]{0,8}" + _CSI + r"{0,4}(?:\([^()\n]{1,38}\)[ \t]?)?" + _CSI + r"{0,4}"
_TOKEN = r"\{\{[A-Z][A-Z0-9_]*_\d+\}\}"
_PU = r"(?P<u>[a-z_][a-z0-9_-]{0,31}|" + _TOKEN + ")"
_PH = r"(?P<h>[A-Za-z0-9][A-Za-z0-9-]{0,62}|" + _TOKEN + ")"

USER_CONTEXTS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?<![A-Za-z])[A-Za-z]:(?:\\{1,2}|/)(?i:users)(?:\\{1,2}|/)(?P<u>"
        + _UCHARS
        + r"{1,64}(?:[ \u00a0]{1,3}"
        + _UCHARS
        + r"{1,64}){0,5})"
    ),
    re.compile(
        r"%(?:5[Cc]|2[Ff])(?i:users)%(?:5[Cc]|2[Ff])(?P<u>[A-Za-z0-9_][A-Za-z0-9._-]{0,63})"
    ),
    re.compile(r"%3[Aa]/(?i:users)/(?P<u>[A-Za-z0-9_][A-Za-z0-9._-]{0,63})"),
    re.compile(
        r"(?<![\w.-])(?:/mnt/[A-Za-z]|/System/Volumes/Data)?(?:/var)?/(?:home|Users)/"
        r"(?P<u>[A-Za-z0-9_][A-Za-z0-9._-]{0,63})"
    ),
    re.compile(r"(?<![\w~/])~(?P<u>[a-z_][a-z0-9_-]{0,31})/"),
    re.compile(
        r"(?<![\w.+-])(?:\d{1,12}\+)?(?P<u>[A-Za-z0-9][A-Za-z0-9-]{0,38})"
        r"@users\.noreply\.github\.com"
    ),
    re.compile(r"(?<![\w-])(?:[A-Za-z]--Users|-Users|-home)-(?P<u>[A-Za-z0-9_]{1,64})"),
    re.compile(
        r"(?<![\w\\:/.%-])[A-Za-z][A-Za-z0-9-]{0,14}\\{1,2}(?P<u>[A-Za-z0-9][A-Za-z0-9._-]{0,63})"
    ),
)
_ENCODED = 6
_DOMAIN = 7

_C = _CSI + r"{0,4}"
_AT = _PU + _C + "@" + _C + _PH + _C
_OSC_END = r"(?:" + _BEL + "|" + _ESC + r"\\)"

PROMPTS: tuple[re.Pattern[str], ...] = (
    re.compile(_PFX + _AT + ":" + _C + r"[~/][^\s$#%]{0,200}[ \t]?[$#%]", re.MULTILINE),
    re.compile(_PFX + r"\[" + _C + _AT + r"[ \t][^\]\n]{1,200}\][$#%]", re.MULTILINE),
    re.compile(_PFX + _AT + r"[ \t]" + _C + r"[~/][^\s]{0,200}[ \t][%$#]", re.MULTILINE),
    re.compile(
        _PFX + _AT + r"[ \t]" + _C + r"(?:MINGW64|MINGW32|MSYS|UCRT64|CLANG64)(?![\w-])",
        re.MULTILINE,
    ),
    re.compile(
        _ESC + r"\][012];" + _PU + "@" + _PH + r"(?:[: \t][^\x07\x1b\\\n]{0,200})?" + _OSC_END
    ),
)
# zsh shows only the last folder outside the home directory: `ana@Anas-MacBook-Pro project %`.
WORD_PROMPT = re.compile(_PFX + _AT + r"[ \t]" + _C + r"[\w.+-]{1,100}[ \t][%$#]", re.MULTILINE)

# scp, sftp and rsync count only where a command starts: at the start of a line (after an
# optional indent and list marker), or after a prompt character ($ % # >), a backtick, a shell
# separator (&& || ; | or an opening parenthesis), optionally followed by sudo. Only options or
# path-like arguments may come before the target.
_COPY_START = (
    r"(?:^[ \t]{0,8}(?:(?:[-*+]|\d{1,3}[.)])[ \t]{1,4})?|(?<=[`;|(&$%#>])[ \t]{0,4})"
    r"(?:sudo[ \t]{1,4})?(?:scp|sftp|rsync)"
)
# A path-like argument holds `/`, a backslash or `~`, has a dot inside a word (`f.txt`, not
# `e.g.` or `etc.`), or ends with `:`.
_COPY_ARG = (
    r"(?:-[pPioeFlJc][ \t]{1,4}[^\s@-][^\s@]{0,200}"
    r"|-[A-Za-z0-9-]{1,30}(?=[ \t])"
    r"|(?=[^\s@]{0,200}[/\\~])[^\s@]{1,200}(?=[ \t])"
    r"|[^\s@./\\~]{1,100}(?:\.[^\s@./\\~]{1,100}){1,10}(?=[ \t])"
    r"|[^\s@]{0,199}:(?=[ \t]))"
)
_COPY_ARGS = r"(?:[ \t]{1,4}" + _COPY_ARG + r"){0,6}"
_SSH_OPTS = r"(?:[ \t]{1,4}-[A-Za-z0-9]{1,12}(?:[ \t]{1,4}[^\s@-][^\s@]{0,200})?){0,6}"
_DOTS = r"(?P<d>(?:\.[A-Za-z0-9-]{1,63}){0,8})"
SSH_TARGETS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?<![\w-])(?:ssh|mosh)"
        + _SSH_OPTS
        + r"[ \t]{1,4}"
        + _PU
        + "@"
        + _PH
        + _DOTS
        + r"(?![\w@-])"
    ),
    re.compile(
        _COPY_START + _COPY_ARGS + r"[ \t]{1,4}" + _PU + "@" + _PH + _DOTS + r"(?=[ \t]|\r?$)",
        re.MULTILINE,
    ),
    re.compile(
        _COPY_START
        + _COPY_ARGS
        + r"(?:[ \t]{1,4}[\w-]{1,64})?[ \t]{1,4}"
        + _PU
        + "@"
        + _PH
        + _DOTS
        + ":",
        re.MULTILINE,
    ),
)

REMOTES: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?<![\w.-])git@(?P<host>[A-Za-z0-9.-]{1,253}):(?P<o>[A-Za-z0-9_.-]{1,100})/"),
    re.compile(
        r"(?:https?|ssh|git)://(?:[^@/\s]{1,64}@)?(?P<host>[A-Za-z0-9.-]{1,253})(?::\d{1,5})?/"
        r"(?P<o>[A-Za-z0-9_.-]{1,100})/(?P<repo>[A-Za-z0-9_.-]{1,100})"
    ),
)

_FORGE_HOSTS = frozenset({"bitbucket.org", "codeberg.org", "sr.ht", "git.sr.ht", "dev.azure.com"})

WINDOWS_HOST = re.compile(r"(?<![\w-])(?:DESKTOP|LAPTOP)-[A-Z0-9]{7}(?![\w-])")
SUFFIX_HOST = re.compile(
    r"(?<![\w.-])[A-Za-z0-9][A-Za-z0-9-]{0,62}(?:\.[A-Za-z0-9][A-Za-z0-9-]{0,62}){0,4}"
    r"\.(?:local|lan|internal|corp|home\.arpa)(?![\w-]|\.\w)"
)
MAC_HOST_PERSON = re.compile(
    r"(?P<n>[A-Z][a-z]{1,30})s-(?:MacBook-Pro|MacBook-Air|MacBook|MBP|iMac|Mac-mini)(?:-\d{1,3})?"
)

# --- identity anchor patterns ---------------------------------------------------------------

INTRO_FROM = re.compile(r"(?<![^\W_])(?i:this[ \t]is|it's|it’s)[ \t]{1,3}")
_FROM_AFTER = re.compile(r" from(?![^\W_])")
_ANGLE_EMAIL = re.compile(
    r"<(?:(?P<local>[\w.+-]{1,64})@[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}|\{\{EMAIL_\d{1,9}\}\})>"
)
_ROBOT_LOCALS = ("noreply", "no-reply", "donotreply", "mailer-daemon", "postmaster", "bounce")
_POSTNOMINAL = re.compile(r",[ \t]{0,3}(?:(?i:jr|sr|phd|md|mba|esq)\.?|III|II)[ \t]{0,3}\Z")
_DOT_LETTER = re.compile(r"\.(?=[^\W\d_])")
MAIL_HEADER = re.compile(
    r"^[ \t]{0,24}(?i:from|to|cc|bcc|reply-to):[ \t]{0,8}(?P<v>[^\n]{1,2000})", re.MULTILINE
)
_MAIL_SPLIT = re.compile(r";|(?<=>)[ \t]{0,8},")
SHORTLOG_LINE = re.compile(r"^[ \t]{0,12}(?P<n>\d{1,9})\t(?P<v>[^\t\r\n]{1,120})\r?$", re.MULTILINE)
SHORTLOG_DEFAULT = re.compile(r"^(?P<v>[^\s(][^\n(]{0,119}?) \(\d{1,9}\):\r?\n {2}", re.MULTILINE)
_SHORTLOG_END = re.compile(r"\(\d{1,9}\):\r?\n {2}")
BLAME = re.compile(
    r"^\^?[0-9a-f]{7,40}[ \t]{1,4}(?:[^\s(][^\s(]{0,200}[ \t]{1,4})?"
    r"\((?P<v>[^\n()\d][^\n()]{0,119}?)[ \t]{1,40}\d{4}-\d\d-\d\d[ \t]\d\d:\d\d:\d\d"
    r"[ \t][+-]\d{4}[ \t]{1,8}\d{1,7}\)",
    re.MULTILINE,
)
PORCELAIN = re.compile(
    r"^(?P<k>author|committer) (?P<v>[^\n]{1,120}?)\r?\n(?P=k)-mail <", re.MULTILINE
)
# Rules of the identity anchors. The registry builds a person from other cues first.
IDENTITY_RULES = frozenset(
    {
        "identity",
        "mail_list",
        "shortlog",
        "blame",
        "header_key",
        "csv",
        "intro_from",
        "json_pair",
        "json_name",
        "json_list",
    }
)
_HEADER_WORDS = (
    "author",
    "owner",
    "maintainer",
    "assignee",
    "reviewer",
    "reporter",
    "creator",
    "contact",
    "approver",
    "requester",
)
_LIST_WORDS = ("contributors", "members", "attendees")
HEADER_KEY = re.compile(
    r"^(?P<i>[ \t]{0,24})(?P<d>[-*+][ \t]{1,4})?(?:\*\*)?(?P<q>[\"']?)(?P<k>(?i:(?:"
    + "|".join(_HEADER_WORDS)
    + r")s?|"
    + "|".join(_LIST_WORDS)
    + r"))(?P=q)[ \t]{0,4}(?:\*\*)?:(?:\*\*)?(?P<v>(?:[ \t\u00a0][^\n]*)?)\r?$",
    re.MULTILINE,
)
_HEADER_SPLIT = re.compile(r"[,;]| and | & ")
_YAML_PAIR = re.compile(r"(?P<k>[\w-]{1,40}):(?:[ \t]{1,8}(?P<v>[^\n]{0,2000}))?")
_COMMENT = re.compile(r"[ \t]#[^\n]*\Z")
_EMAIL_FIELD = re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}")
TEXT_PAIR = re.compile(
    r"(?:\"(?P<k1>[\w-]{1,40})\"|\\\"(?P<k2>[\w-]{1,40})\\\"|'(?P<k3>[\w-]{1,40})')"
    r"[ \t]{0,4}:[ \t]{0,4}"
    r"(?:\"(?P<v1>[^\"\\\n]{0,300})\"|\\\"(?P<v2>[^\"\\\n]{0,300})\\\"|'(?P<v3>[^'\\\n]{0,300})'"
    r"|(?P<o>[{\[]))"
)
_BRACKET = re.compile(r"[{}\[\]]")
# The domain of an email that may be a whole CSV field (see _csv_names).
_CSV_DOMAIN = re.compile(r"[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}")
_LOCAL_CHAR = re.compile(r"[\w.+-]")
_READ_PREFIX = re.compile(r"^[ \t]{0,8}\d{1,9}→", re.MULTILINE)
_QUOTED = re.compile(r"\"([^\"\\\n]{1,300})\"|\\\"([^\"\\\n]{1,300})\\\"|'([^'\\\n]{1,300})'")


# The tokens _escape_view reads: an escape, a quote or a real newline.
_ESCAPE_TOKEN = re.compile(r'\\.|["\n]')

PATTERNS: tuple[re.Pattern[str], ...] = (
    _WORD,
    STRONG_INTRO,
    WEAK_INTRO,
    HONORIFIC,
    SALUTATION,
    LABEL_TIMESTAMP,
    LABEL_BOLD,
    LABEL_HEADING,
    LABEL_COLON,
    GIT_IDENTITY,
    GIT_CONFIG,
    GIT_SECTION,
    GIT_SECTION_NAME,
    MAILBOX,
    _EMAILISH,
    _ANY_WORD,
    *USER_CONTEXTS,
    *PROMPTS,
    *SSH_TARGETS,
    *REMOTES,
    WINDOWS_HOST,
    SUFFIX_HOST,
    MAC_HOST_PERSON,
    PACK_STRONG,
    PACK_WEAK,
    PACK_HONORIFIC,
    PACK_SALUTATION,
    _TR_SUFFIX,
    _READ_PREFIX,
    _CSV_DOMAIN,
    _LOCAL_CHAR,
    INTRO_FROM,
    _ANGLE_EMAIL,
    _POSTNOMINAL,
    _DOT_LETTER,
    MAIL_HEADER,
    _MAIL_SPLIT,
    SHORTLOG_LINE,
    SHORTLOG_DEFAULT,
    BLAME,
    PORCELAIN,
    HEADER_KEY,
    _HEADER_SPLIT,
    _YAML_PAIR,
    _EMAIL_FIELD,
    TEXT_PAIR,
    _BRACKET,
    _QUOTED,
    WORD_PROMPT,
    LABEL_WORDS,
    LABEL_SALUTATION,
    LABEL_PACK_SALUTATION,
    _ESCAPE_TOKEN,
)


def _is_forge(host: str, repo: str) -> bool:
    h = host.casefold()
    return "git" in h or h in _FORGE_HOSTS or repo.endswith(".git")


_USER_GUARDS: tuple[tuple[str, ...], ...] = (
    ("users",),
    ("users",),
    ("users",),
    ("/home/", "/users/"),
    ("~",),
    ("noreply",),
    ("-users-", "-home-"),
    ("\\",),
)


_PROFILE_SEP = re.compile(r"[ \u00a0]")
_PROFILE_WORD = re.compile(r"[^ \u00a0]+")
_NAME_SHAPE = re.compile(r"[^\W\d_](?:[^\W\d_]|['’-](?=[^\W\d_])){0,63}")
_HARD_PATH_END = frozenset("\\/>\"'")
_SOFT_PATH_END = frozenset({"", "\r", "\n", ",", ":"})


def _name_shaped(word: str) -> bool:
    return word[:1].isupper() and _NAME_SHAPE.fullmatch(word) is not None


# A folder name ends a profile only when what follows it is not another name-shaped word:
# the end of the run (a separator, terminator or line end) or a word such as `2`.
def _folder_at(words: Sequence[str], i: int) -> bool:
    for size in (1, 2):
        rest = i + size
        if rest > len(words) or not lx.is_windows_folder(" ".join(words[i:rest])):
            continue
        if rest == len(words) or not _name_shaped(words[rest]):
            return True
    return False


def _profile_joins(word: str) -> bool:
    if lx.is_windows_folder(word) or lx.is_known_surname(word):
        return True
    return not lx.is_common(word) or word.casefold() in lx.PARTICLES


def _profile_words(value: str, *, shaped: bool) -> str:
    end = 0
    found = list(_PROFILE_WORD.finditer(value))
    words = [m.group() for m in found]
    for i, m in enumerate(found):
        word = m.group()
        if i == 0:
            if shaped and not _name_shaped(word):
                return word
            end = m.end()
            continue
        if _folder_at(words, i):
            break
        if not shaped or (_name_shaped(word) and _profile_joins(word)):
            end = m.end()
        elif word not in lx.PARTICLES:
            break
    return value[:end]


def iter_contexts(text: str) -> Iterator[ContextHit]:
    low = text.lower()
    for idx, (pat, guards) in enumerate(zip(USER_CONTEXTS, _USER_GUARDS, strict=True)):
        if not any(g in low for g in guards):
            continue
        for m in pat.finditer(text):
            matched = m.group("u").rstrip(".")
            start = m.start("u")
            after = start + len(matched)
            ending = text[after : after + 3].lstrip(" \t")[:1]
            value = matched
            if _PROFILE_SEP.search(value):
                value = _profile_words(value, shaped=ending not in _HARD_PATH_END)
            multi_word = _PROFILE_SEP.search(value) is not None
            soft = multi_word and (value != matched or ending in _SOFT_PATH_END)
            if value:
                end = start + len(value)
                yield ContextHit(
                    "user",
                    value,
                    start,
                    end,
                    idx != _DOMAIN,
                    text[start : start + 130],
                    idx == _ENCODED,
                    soft,
                )
    prompts = (*PROMPTS, WORD_PROMPT) if "@" in text else ()
    for pat in prompts:
        for m in pat.finditer(text):
            u, h = m.group("u"), m.group("h")
            if not u.startswith("{{"):
                yield ContextHit("user", u, m.start("u"), m.end("u"))
            if not h.startswith("{{"):
                yield ContextHit("host", h, m.start("h"), m.end("h"))
    ssh = (
        SSH_TARGETS
        if "@" in text and any(cmd in low for cmd in ("ssh", "mosh", "scp", "sftp", "rsync"))
        else ()
    )
    for pat in ssh:
        for m in pat.finditer(text):
            u, h = m.group("u"), m.group("h")
            if not u.startswith("{{"):
                yield ContextHit("user", u, m.start("u"), m.end("u"))
            if not h.startswith("{{") and not m.group("d"):
                yield ContextHit("host", h, m.start("h"), m.end("h"))
    remotes = REMOTES if "git@" in low or "://" in low else ()
    for i, pat in enumerate(remotes):
        for m in pat.finditer(text):
            if i == 1 and not _is_forge(m.group("host"), m.group("repo")):
                continue
            value = m.group("o").rstrip(".")
            if value:
                yield ContextHit("remote", value, m.start("o"), m.start("o") + len(value))


def mac_host_person(host: str) -> str | None:
    m = MAC_HOST_PERSON.fullmatch(host.split(".", 1)[0])
    return m.group("n") if m else None


# --- pass 1 ---------------------------------------------------------------------------------


def _order(seg: Segment, offset: int) -> Order:
    return (2, seg.index, offset)


def _add_name(
    out: list[NameCandidate],
    parsed: ParsedName | None,
    strength: Strength,
    order: Order,
    rule: str,
    *,
    lexicon: bool,
    min_words: int = 1,
    max_words: int = 4,
    hard_first: bool = False,
    hard_middle: bool = False,
    scope: _Scope | None = None,
) -> bool:
    if parsed is None or not min_words <= len(parsed.words) <= max_words:
        return False
    word = parsed.words[0]
    if (
        strength == "weak"
        and len(parsed.words) == 1
        and lx.is_noalias_surname(word)
        and lx.is_common_like(word)
    ):
        return False
    if not acceptable(
        parsed.words,
        lexicon=lexicon,
        max_words=max_words,
        hard_first=hard_first,
        hard_middle=hard_middle,
        scope=scope,
    ):
        return False
    packs = frozenset() if scope is None else scope.codes
    out.append(
        NameCandidate(
            parsed.tokens, parsed.words, strength, order, rule, packs=packs, uncut=parsed.uncut
        )
    )
    return True


# A 2-3 word weak-rule name whose later words are common only because they are known surnames.
def _common_tail(words: Sequence[str], max_words: int, scope: _Scope | None = None) -> bool:
    if not 2 <= len(words) <= max_words or lx.is_stop(" ".join(words)):
        return False
    if not _uncommon_name(words[0], scope) or lx.is_function_word(words[0]):
        return False
    rest = words[1:]
    if not any(lx.is_known_surname(w) for w in rest):
        return False
    return all(
        lx.is_known_surname(w)
        or (_uncommon_name(w, scope) and not lx.is_label_stop(w) and not lx.is_mailbox_stop(w))
        for w in rest
    )


def _add_weak(
    out: list[NameCandidate],
    parsed: ParsedName | None,
    order: Order,
    rule: str,
    *,
    max_words: int,
    scope: _Scope | None = None,
) -> None:
    if parsed is None or _add_name(
        out, parsed, "weak", order, rule, lexicon=True, max_words=max_words, scope=scope
    ):
        return
    tail = _common_tail(parsed.words, min(max_words, 3), scope)
    if tail or _common_head(parsed.words, min(max_words, 3), scope):
        packs = frozenset() if scope is None else scope.codes
        out.append(
            NameCandidate(
                parsed.tokens,
                parsed.words,
                "weak",
                order,
                rule,
                cap_common=tail,
                packs=packs,
                uncut=parsed.uncut,
            )
        )


_ADDRESS_HEADS = _keys(lx.ADDRESS_HEADS) | _keys(
    w
    for p in SALUTATION_PHRASES + CLOSING_PHRASES + tuple(_pack_phrases("salutations"))
    for w in p.split()
)
_ADDRESS_NOUNS = _keys(lx.ADDRESS_NOUNS)
# A few pack words that are never rejected are not given names, and do not start one here.
_NOT_HEADS = _keys(["into", "lo", "dom", "asia", "jos", "tai", "oli"])
# Given names that are also common words, global and from every pack. The list does not
# follow _PACKS, so the existing cues give the same candidates with the packs off.
_NAME_HEADS = (
    _keys(lx.AMBIGUOUS_NAMES) | _keys(a for p in _packs.PACKS for a in p.ambiguous)
) - _NOT_HEADS
# Titles written after the name ("Ali Bey", "Ayşe Hanım"). They are no surname.
_POSTPOSED_TITLES = _keys(
    [
        "bey",
        "beyefendi",
        "hanım",
        "hanim",
        "hanımefendi",
        "hanimefendi",
        "efendi",
        "beyler",
        "beyin",
        "beye",
        "beyi",
        "hanımlar",
        "hanımın",
        "hanıma",
        "hanımı",
        "hanimlar",
        "hanimin",
        "hanima",
        "hanimi",
    ]
)


# A 2-3 word name whose first word is a given name that is also a common word, while no later
# word is common ("Mr Ali Demir": "ali" is PT "there"). The registry gives a common word no
# case-insensitive alias of its own, so a later "ali" stays and only the full name or the
# other words are redacted. Any other common first word ("Hello Docker Desktop!") is no name.
def _common_head(words: Sequence[str], max_words: int, scope: _Scope | None = None) -> bool:
    if not 2 <= len(words) <= max_words or lx.is_stop(" ".join(words)):
        return False
    head = words[0]
    k = lx.key(head)
    if (
        k not in _NAME_HEADS
        or k in _ADDRESS_HEADS
        or lx.is_stop(head)
        or lx.is_hard_stop(head)
        or lx.is_label_stop(head)
        or lx.is_function_word(head)
        or (k in _SENTENCE_STARTERS and k not in _NAME_STARTERS)
    ):
        return False
    if scope is not None and (scope.is_hard(head) or lx.key(head) in scope.starters):
        return False
    return all(
        _uncommon_name(w, scope)
        and not lx.is_label_stop(w)
        and not lx.is_function_word(w)
        and lx.key(w) not in _ADDRESS_NOUNS
        and lx.key(w) not in _POSTPOSED_TITLES
        for w in words[1:]
    )


def _add_longest(
    out: list[NameCandidate],
    parsed: ParsedName | None,
    strength: Strength,
    order: Order,
    rule: str,
    *,
    lexicon: bool,
    min_words: int,
    max_words: int,
    hard_first: bool = False,
    hard_middle: bool = False,
    scope: _Scope | None = None,
) -> None:
    if parsed is None:
        return
    for cand in parsed.prefixes():
        if len(cand.words) < min_words:
            return
        if len(cand.words) == 1 and _weak_single(cand.words[0]):
            continue
        if _particle_phrase(cand, scope if lexicon else None):
            continue
        if _add_name(
            out,
            cand,
            strength,
            order,
            rule,
            lexicon=lexicon,
            min_words=1,
            max_words=max_words,
            hard_first=hard_first,
            hard_middle=hard_middle,
            scope=scope,
        ):
            return


def _particle_phrase(parsed: ParsedName | None, scope: _Scope | None = None) -> bool:
    if parsed is None or len(parsed.tokens) == len(parsed.words) or len(parsed.words) < 2:
        return False
    if scope is None:
        return all(_plain_common(w) for w in parsed.words)
    return all(_plain_common(w) or scope.is_common(w) for w in parsed.words)


def _plain_common(word: str) -> bool:
    return lx.is_common_like(word) and lx.key(word) not in lx.AMBIGUOUS_NAMES


def cut_suffix(word: str) -> str:
    m = _TR_SUFFIX.search(word)
    if m is None or not m.group()[1:].islower():
        return word
    return word[: m.start()]


# TR names take case suffixes after an apostrophe (Yılmaz'dır, Ayşe'nin); the suffix is cut
# from each word before the checks and before registration. A one-letter stem is not cut, so
# "D'arvenne" stays whole, and each cut word is kept in uncut.
def _cut_parsed(parsed: ParsedName | None) -> ParsedName | None:
    if parsed is None:
        return None
    words = tuple(cut_suffix(w) for w in parsed.words)
    uncut = tuple(w for w, c in zip(parsed.words, words, strict=True) if w != c)
    if not uncut:
        return parsed
    tokens = tuple(cut_suffix(t) for t in parsed.tokens)
    return ParsedName(tokens, words, parsed.end, parsed.cuts, parsed.ends, uncut)


def _pack_parsed(parsed: ParsedName | None, scope: _Scope) -> ParsedName | None:
    return _cut_parsed(parsed) if scope.suffixes else parsed


# Existing cues cut the suffix too ("my name is Ayşe Yılmaz'dır"), but they may only add
# redaction. The cut name is kept when it passes the checks with the same shape as the uncut
# name (or the uncut name gave nothing); it then carries the uncut name, whose variants the
# registry keeps. Otherwise the uncut candidate is kept as before. Like _PACKS, this is a
# module-level switch so that tests can patch it to False and compare with the old result.
_CUT_EXISTING = True

_Adder = Callable[[list[NameCandidate], ParsedName | None], None]


def _same_shape(a: NameCandidate, b: NameCandidate) -> bool:
    return (len(a.words), a.strength, a.rule, a.cap_common) == (
        len(b.words),
        b.strength,
        b.rule,
        b.cap_common,
    )


def _add_cut(out: list[NameCandidate], parsed: ParsedName | None, add: _Adder) -> None:
    cut = _cut_parsed(parsed) if _CUT_EXISTING else parsed
    if cut is parsed:
        add(out, parsed)
        return
    plain: list[NameCandidate] = []
    add(plain, parsed)
    found: list[NameCandidate] = []
    add(found, cut)
    if not found or (plain and not _same_shape(found[0], plain[0])):
        out.extend(plain)
        return
    c = found[0]
    if plain and plain[0].tokens != c.tokens:
        c = replace(c, raw_tokens=plain[0].tokens, raw_words=plain[0].words)
    out.append(c)


def _after_break(text: str, start: int) -> bool:
    i = start
    while i > 0 and start - i < 8 and text[i - 1] in " \t":
        i -= 1
    return i == 0 or text[i - 1] in "\r\n.!?,:"


def _lowered(text: str) -> str:
    # str.lower keeps every offset except for U+0130, which lowers to two characters.
    low = text.replace("İ", "i").lower()
    return low if len(low) == len(text) else "".join(c.lower()[:1] for c in text)


# finditer with a (?<![^\W_]) left bound: a match inside a word is dropped and the search
# resumes one character later, so a cue that starts inside the dropped match is still found.
def _bounded(pattern: re.Pattern[str], text: str, hay: str) -> Iterator[re.Match[str]]:
    pos = 0
    while True:
        m = pattern.search(hay, pos)
        if m is None:
            return
        start = m.start()
        if start == 0 or not text[start - 1].isalnum():
            yield m
            pos = m.end()
        else:
            pos = start + 1


# The name after a pack honorific ends before a title of any pack that starts a new name, so
# "Pan Jan Nowak Domnul Ion Popescu" gives two names and "Pan Pan Pan ..." parses nothing. A
# title with no name word after it is a surname ("Pan Jan Pan przyszedł", "Domnul Ion Pan a
# venit"), unless two name words come before it ("Pan Jan Nowak Pani") or it is written with
# its dot ("Dl."). "Sr", "Sig", "Dl" and the other dot titles count only with the dot.
# read_tokens with its default limit reads at most 8 words of up to 64 letters, each followed
# by up to 3 blanks and one more character it looks at.
_TOKEN_REACH = 8 * (64 + 4) + 1


def _title_stop(text: str, toks: Sequence[tuple[str, int, int]]) -> int:
    for k, (tok, _s, end) in enumerate(toks):
        if tok not in _TITLE_WORDS:
            continue
        dotted = text[end : end + 1] == "."
        if tok in _TITLES_NEED_DOT and not dotted:
            continue
        if dotted or k >= 2 or (k + 1 < len(toks) and is_name_word(toks[k + 1][0], strict=True)):
            return k
    return len(toks)


# Where the name ended before titles of other packs split it: at the next honorific of the
# same pack, whatever follows it.
def _same_pack_stop(toks: Sequence[tuple[str, int, int]], codes: frozenset[str]) -> int:
    for k, (tok, _s, _e) in enumerate(toks):
        if _HONORIFIC_TOKENS.get(tok, frozenset()) & codes:
            return k
    return len(toks)


def _pack_honorific(
    toks: Sequence[tuple[str, int, int]],
    cue: str,
    scope: _Scope,
    order: Order,
    out: list[NameCandidate],
    *,
    exempt: bool,
) -> None:
    parsed = _pack_parsed(parse_name(toks, strict=True), scope)
    # "Pan" and "Pani" are also English words ("the Pan Pacific", "Pan Macmillan").
    if parsed is None or (_cue_key(cue) in _MULTI and len(parsed.words) < 2):
        return
    # A title left at the end of the name is the surname ("Pan Jan Pan przyszedł"), so
    # the pack's own word sets do not reject it.
    titles = _keys(w for w in parsed.words[1:] if w in _TITLE_WORDS) if exempt else frozenset()
    if titles:
        scope = replace(scope, hard=scope.hard - titles, common=scope.common - titles)
    _add_weak(out, parsed, order, "honorific", max_words=3, scope=scope)


def _pack_cue_names(seg: Segment, out: list[NameCandidate], labels: Sequence[int]) -> None:
    if not _PACKS:
        return
    text = seg.text
    low = _lowered(text)
    for m in _bounded(PACK_STRONG, text, low):
        cue = m.group("c")
        scope = _scope("strong", cue)
        if scope is None or (_cue_key(cue) in _ANCHORED and not _after_break(text, m.start())):
            continue
        parsed = parse_name(
            read_tokens(text, m.end(), limit=16),
            strict=False,
            stop_function=True,
            stop_starters=True,
            max_words=6,
            particles=_INTRO_PARTICLES,
            scope=scope,
        )
        _add_longest(
            out,
            _pack_parsed(parsed, scope),
            "strong",
            _order(seg, m.end()),
            "intro",
            lexicon=False,
            min_words=1,
            max_words=6,
            hard_first=True,
            scope=scope,
        )
    for m in _bounded(PACK_WEAK, text, low):
        scope = _scope("weak", m.group("c"))
        if scope is None:
            continue
        parsed = parse_name(
            read_tokens(text, m.end()), strict=True, stop_starters=True, scope=scope
        )
        _add_longest(
            out,
            _pack_parsed(parsed, scope),
            "weak",
            _order(seg, m.end()),
            "weak_intro",
            lexicon=True,
            min_words=2,
            max_words=4,
            hard_middle=True,
            scope=scope,
        )
    # The candidates depend only on the cue and the text the tokens can reach, so a repeated
    # honorific ("Domnul Ion Pan Domnul Ion Pan ...") is worked out once and copied.
    honorifics: dict[tuple[str, str], list[NameCandidate]] = {}
    for m in _bounded(PACK_HONORIFIC, text, text):
        cue = m.group("c")
        scope = _scope("honorifics", cue)
        if scope is None:
            continue
        order = _order(seg, m.end())
        key = (cue, text[m.end() : m.end() + _TOKEN_REACH])
        found = honorifics.get(key)
        if found is None:
            found = honorifics[key] = []
            toks = read_tokens(text, m.end())
            split = _title_stop(text, toks)
            _pack_honorific(toks[:split], cue, scope, order, found, exempt=True)
            # The read that stops only at the same pack's honorifics is kept as well, so a
            # split never leaves a name in clear that it found before ("Domnul Ion Pan
            # Popescu").
            same = _same_pack_stop(toks, scope.codes)
            if same != split:
                _pack_honorific(toks[:same], cue, scope, order, found, exempt=False)
        out.extend(replace(c, order=order) for c in found)
    for m in _greetings(PACK_SALUTATION, LABEL_PACK_SALUTATION, text, labels):
        scope = _scope("salutations", m.group("c"))
        if scope is None:
            continue
        if scope.codes & _TITLED_PACKS:
            _greeting_title(text, m.end(), scope, _order(seg, m.end()), out)
        parsed = parse_name(read_tokens(text, m.end()), strict=True)
        if parsed is None or _to_role(parsed):
            continue
        q = parsed.end
        while q < len(text) and text[q] in " \t":
            q += 1
        if q < len(text) and text[q] not in ",!.\r\n":
            continue
        parsed = _pack_parsed(parsed, scope)
        _add_weak(out, parsed, _order(seg, m.end()), "salutation", max_words=3, scope=scope)


# "Cześć Pani Kowalska," and "Dobrý den, pane Novák,": one capitalised word after the title,
# then ",", "!", "." or the line end, as for the other greetings. A stop word or a role
# ("Panie Dyrektorze") is no name; the pack's ambiguous names ("Róża") are.
def _greeting_title(
    text: str, pos: int, scope: _Scope, order: Order, out: list[NameCandidate]
) -> None:
    t = _GREETING_TITLE.match(text, pos)
    if t is None:
        return
    toks = read_tokens(text, t.end(), limit=1)
    if not toks:
        return
    word, _start, end = toks[0]
    q = end
    while q < len(text) and text[q] in " \t":
        q += 1
    if q < len(text) and text[q] not in ",!.\r\n":
        return
    k = lx.key(word)
    if (
        not is_name_word(word, strict=True)
        or lx.is_stop(word)
        or lx.is_common(word)
        or scope.is_hard(word)
        or scope.is_common(word)
        or k in scope.calendar
        or k in _TITLE_STOPS
    ):
        return
    parsed = _pack_parsed(parse_name(toks, strict=True), scope)
    _add_weak(out, parsed, order, "salutation", max_words=1, scope=scope)


# Where the message starts on each line that opens with a speaker label, as _label_of
# reads it but without headings and only for labels of LABEL_WORDS. Each line is read once.
def _label_end(line: str) -> int | None:
    t = LABEL_TIMESTAMP.match(line)
    start = t.end() if t else 0
    m = LABEL_BOLD.match(line, start)
    if m is None:
        if LABEL_HEADING.match(line, start):
            return None
        m = LABEL_COLON.match(line, start)
    if m is None or not LABEL_WORDS.fullmatch(m.group(1).strip()):
        return None
    return m.end()


def _label_ends(text: str) -> list[int]:
    if ":" not in text:
        return []
    ends = []
    for off, line in _lines(text):
        end = _label_end(line)
        if end is not None:
            ends.append(off + end)
    return ends


# The greetings at line start and those right after a speaker label, in text order.
def _greetings(
    at_line: re.Pattern[str], after_label: re.Pattern[str], text: str, labels: Sequence[int]
) -> Iterator[re.Match[str]]:
    labelled = (m for m in (after_label.match(text, pos) for pos in labels) if m)
    return heapq.merge(at_line.finditer(text), labelled, key=lambda m: m.start())


# A greeting to an assistant ("Hi Qwen,") names no person.
def _to_role(parsed: ParsedName) -> bool:
    return all(lx.is_role_label(w) for w in parsed.words)


def _cue_names(seg: Segment, out: list[NameCandidate]) -> None:
    text = seg.text
    for m in STRONG_INTRO.finditer(text):
        parsed = parse_name(
            read_tokens(text, m.end(), limit=16),
            strict=False,
            stop_function=True,
            stop_starters=True,
            max_words=6,
            particles=_INTRO_PARTICLES,
        )
        order = _order(seg, m.end())
        _add_cut(
            out,
            parsed,
            partial(
                _add_longest,
                strength="strong",
                order=order,
                rule="intro",
                lexicon=False,
                min_words=1,
                max_words=6,
                hard_first=True,
            ),
        )
    for m in WEAK_INTRO.finditer(text):
        parsed = parse_name(read_tokens(text, m.end()), strict=True, stop_starters=True)
        order = _order(seg, m.end())
        _add_cut(
            out,
            parsed,
            partial(
                _add_longest,
                strength="weak",
                order=order,
                rule="weak_intro",
                lexicon=True,
                min_words=2,
                max_words=4,
                hard_middle=True,
            ),
        )
    for m in HONORIFIC.finditer(text):
        parsed = parse_name(read_tokens(text, m.end()), strict=True)
        order = _order(seg, m.end())
        _add_cut(
            out,
            parsed,
            partial(_add_weak, order=order, rule="honorific", max_words=3),
        )
    labels = _label_ends(text)
    for m in _greetings(SALUTATION, LABEL_SALUTATION, text, labels):
        parsed = parse_name(read_tokens(text, m.end()), strict=True)
        if parsed is None or _to_role(parsed):
            continue
        q = parsed.end
        while q < len(text) and text[q] in " \t":
            q += 1
        if q < len(text) and text[q] not in ",!.\r\n":
            continue
        order = _order(seg, m.end())
        _add_cut(
            out,
            parsed,
            partial(_add_weak, order=order, rule="salutation", max_words=3),
        )
    for m in INTRO_FROM.finditer(text):
        parsed = parse_name(read_tokens(text, m.end()), strict=True, stop_starters=True)
        if parsed is None or not _FROM_AFTER.match(text, parsed.end):
            continue
        c = _identity_check(parsed, _order(seg, m.end()), "intro_from")
        if c is not None:
            out.append(c)
    _pack_cue_names(seg, out, labels)


def _lines(text: str) -> Iterator[tuple[int, str]]:
    pos = 0
    for line in text.split("\n"):
        yield pos, line.rstrip("\r")
        pos += len(line) + 1


def _signatures(seg: Segment, out: list[NameCandidate]) -> None:
    lines = list(_lines(seg.text))
    following: list[int] = [-1] * len(lines)
    nxt = -1
    for i in range(len(lines) - 1, -1, -1):
        following[i] = nxt
        if lines[i][1].strip():
            nxt = i
    # A pack sign-off and the line after it give the same candidates each time they repeat
    # ("Mvh\nMvh\n..."), so those are worked out once per pair and copied with a new order.
    closings: dict[str, bool] = {}
    pack_seen: dict[tuple[str, str], list[NameCandidate]] = {}
    for i, (_off, line) in enumerate(lines):
        stripped = line.strip()
        if len(stripped) > 32 or following[i] < 0:
            continue
        closing = closings.get(stripped)
        if closing is None:
            closing = closings[stripped] = (
                stripped == "--" or lx.key(stripped.rstrip(",.!:").strip()) in CLOSINGS
            )
        off2, name_line = lines[following[i]]
        if closing:
            order = _order(seg, off2)
            _add_cut(
                out,
                full_name(name_line, strict=True),
                partial(_add_weak, order=order, rule="signature", max_words=4),
            )
            continue
        found = pack_seen.get((stripped, name_line))
        if found is None:
            scope = _scope("signoffs", stripped.rstrip(",.!:"))
            found = pack_seen[(stripped, name_line)] = []
            if scope is not None:
                parsed = _pack_parsed(full_name(name_line, strict=True), scope)
                _add_weak(found, parsed, _order(seg, off2), "signature", max_words=4, scope=scope)
        order = _order(seg, off2)
        out.extend(replace(c, order=order) for c in found)


def _label_of(line: str) -> str | None:
    m = LABEL_TIMESTAMP.match(line)
    s = line[m.end() :] if m else line
    for pat in (LABEL_BOLD, LABEL_HEADING, LABEL_COLON):
        lm = pat.match(s)
        if lm:
            return lm.group(1).strip()
    return None


@dataclass
class _LabelStat:
    parsed: ParsedName
    order: Order
    count: int = 0


def _speaker_labels(segments: Sequence[Segment], out: list[NameCandidate]) -> None:
    stats: dict[str, _LabelStat] = {}
    for seg in segments:
        if seg.key_path != () or seg.zone != "conversation":
            continue
        for off, line in _lines(seg.text):
            label = _label_of(line)
            if not label:
                continue
            parsed = full_name(label, strict=True)
            if parsed is None:
                continue
            role = all(lx.is_role_label(w) for w in parsed.words)
            if not role and any(lx.is_label_stop(w) for w in parsed.words):
                continue
            k = lx.key(" ".join(parsed.tokens))
            stat = stats.get(k)
            if stat is None:
                stat = stats[k] = _LabelStat(parsed, _order(seg, off))
            stat.count += 1
    if len(stats) < 2:
        return
    for stat in stats.values():
        if (
            stat.count >= 2
            and not _to_role(stat.parsed)
            and acceptable(stat.parsed.words, lexicon=True, plurals=True)
        ):
            _add_name(out, stat.parsed, "strong", stat.order, "label", lexicon=True)


def _git_names(seg: Segment, out: list[NameCandidate]) -> None:
    text = seg.text
    for m in GIT_IDENTITY.finditer(text):
        parsed = full_name(m.group(1), strict=False)
        _add_name(out, parsed, "strong", _order(seg, m.start(1)), "git", lexicon=False)
    for m in GIT_CONFIG.finditer(text):
        idx = next(i for i in (1, 2, 3) if m.group(i) is not None)
        parsed = full_name(m.group(idx), strict=False)
        _add_name(out, parsed, "strong", _order(seg, m.start(idx)), "git", lexicon=False)
    section = ""
    for off, line in _lines(text):
        sm = GIT_SECTION.fullmatch(line)
        if sm:
            section = sm.group(1).casefold()
            continue
        if section != "user":
            continue
        nm = GIT_SECTION_NAME.fullmatch(line)
        if nm:
            parsed = full_name(nm.group(1), strict=False)
            _add_name(out, parsed, "strong", _order(seg, off), "git", lexicon=False)


def _json_field(seg: Segment, out: list[NameCandidate]) -> None:
    path = seg.key_path
    if not path or not isinstance(path[-1], str):
        return
    last = path[-1]
    parent = next((k for k in reversed(path[:-1]) if isinstance(k, str)), None)
    if last in NAME_KEYS or (last == "name" and parent in NAME_PARENT_KEYS):
        parsed = full_name(seg.text, strict=False)
        _add_name(out, parsed, "strong", _order(seg, 0), "json_field", lexicon=False)


def _machine(seg: Segment, caps: Captures) -> None:
    text = seg.text
    for hit in iter_contexts(text):
        order = _order(seg, hit.start)
        if not hit.register:
            continue
        if hit.kind == "user":
            rule = "encoded" if hit.encoded else "context_end" if hit.soft else "context"
            caps.accounts.append(AccountCandidate(hit.value, order, rule, hit.tail))
        elif hit.kind == "host":
            caps.hosts.append(HostCandidate(hit.value, order, False, "prompt"))
        else:
            caps.remotes.append(AccountCandidate(hit.value, order, "remote"))
    for m in WINDOWS_HOST.finditer(text):
        caps.hosts.append(HostCandidate(m.group(), _order(seg, m.start()), True, "windows"))
    for m in SUFFIX_HOST.finditer(text):
        caps.hosts.append(HostCandidate(m.group(), _order(seg, m.start()), True, "suffix"))
    for m in MAILBOX.finditer(text):
        caps.mailboxes.append(MailboxCandidate(m.group(1), m.group(2), _order(seg, m.start())))


SPELLINGS = 8


def is_ascii_case(word: str) -> bool:
    return word.isascii() and not word.isupper()


# Up to SPELLINGS distinct spellings per key that are not ASCII or are all caps, first seen
# first. The ASCII spellings that are not all caps share one more bucket that keeps only the
# most frequent of them, so case forms of an ASCII word never use up the slots.
class Spellings:
    def __init__(self) -> None:
        self._slots: dict[str, dict[str, list[int]]] = {}
        self._ascii: dict[str, dict[str, list[int]]] = {}
        self._clock = 0

    def add(self, k: str, word: str) -> None:
        self._clock += 1
        if is_ascii_case(word):
            forms = self._ascii.setdefault(k, {})
        else:
            forms = self._slots.setdefault(k, {})
            if word not in forms and len(forms) >= SPELLINGS:
                return
        entry = forms.get(word)
        if entry is None:
            forms[word] = [1, self._clock]
        else:
            entry[0] += 1

    def written(self) -> dict[str, dict[str, int]]:
        out: dict[str, dict[str, int]] = {}
        for k in self._slots.keys() | self._ascii.keys():
            items = list(self._slots.get(k, {}).items())
            ascii_forms = self._ascii.get(k)
            if ascii_forms:
                items.append(max(ascii_forms.items(), key=lambda it: (it[1][0], -it[1][1])))
            items.sort(key=lambda it: it[1][1])
            out[k] = {w: e[0] for w, e in items}
        return out


def _capitalized(text: str, into: set[str], written: Spellings) -> None:
    for m in _ANY_WORD.finditer(_EMAILISH.sub(" ", text)):
        w = m.group()
        if w[0].isupper():
            k = lx.key(w)
            into.add(k)
            written.add(k, w)


# --- identity anchors -----------------------------------------------------------------------
# Lines and keys that name a person beside an address, in git output, under a header key, in a
# CSV export or in JSON (docs/transcript.md, Identity lines). Every name goes through
# identity_name and registers as a strong candidate.


def _is_title(tok: str) -> bool:
    return tok.rstrip(".") in _TITLE_WORDS


def _is_initial(tok: str) -> bool:
    letter = tok[:-1] if tok.endswith(".") else tok
    return len(letter) == 1 and letter.isalpha() and letter.isupper()


def _split_glued(toks: Iterable[str]) -> list[str]:
    out: list[str] = []
    for tok in toks:
        start = 0
        for m in _DOT_LETTER.finditer(tok):
            if tok[m.end()].isupper():
                out.append(tok[start : m.end()])
                start = m.end()
        out.append(tok[start:])
    return out


# The weak-cue rules decide whether the words are a name. The candidate is strong and does not
# carry the common-surname mark, so it never adds a single-word alias to a person another cue
# found.
def _identity_check(parsed: ParsedName | None, order: Order, rule: str) -> NameCandidate | None:
    if parsed is None or not 2 <= len(parsed.words) <= 4:
        return None
    for w in parsed.words:
        if lx.is_mailbox_stop(w) or lx.is_org_word(w) or lx.is_placeholder(w):
            return None
    if lx.is_placeholder_pair(" ".join(parsed.words)):
        return None
    found: list[NameCandidate] = []
    _add_weak(found, parsed, order, rule, max_words=4)
    return NameCandidate(parsed.tokens, parsed.words, "strong", order, rule) if found else None


def identity_name(
    stretch: str,
    reorder: bool = False,
    *,
    strict: bool = True,
    order: Order = (2, 0, 0),
    rule: str = "identity",
) -> NameCandidate | None:
    if len(stretch) > 240:
        return None
    shape = _identity_shape(stretch, reorder, strict)
    if shape is None:
        return None
    tokens, words, written = shape
    if not written:
        return NameCandidate(tokens, words, "strong", order, rule)
    return NameCandidate(
        tokens, words, "strong", order, rule, raw_tokens=written, raw_words=words, written=True
    )


# Tokens, words and, when initials were dropped or the name was turned around, the stretch as
# written. Shortlog, CSV and JSON repeat the same values, so the results are cached for one
# capture() call.
@lru_cache(maxsize=4096)
def _identity_shape(
    stretch: str, reorder: bool, strict: bool
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]] | None:
    s = stretch.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        s = s[1:-1].strip()
    s = _POSTNOMINAL.sub("", s)
    if not s or len(s) > 120:
        return None
    written = s.split()
    while written and _is_title(written[0]):
        written.pop(0)
    if "," in s:
        if not reorder or s.count(",") != 1:
            return None
        before, after = s.split(",")
        head = _split_glued(after.split())
        while head and _is_title(head[0]):
            head.pop(0)
        given = [t for t in head if not _is_initial(t)]
        last = _split_glued(before.split())
        if len(given) != 1 or not head or head[0] != given[0] or not 1 <= len(last) <= 2:
            return None
        parts = given + last
        changed = True
    else:
        glued = _split_glued(written)
        parts = [t for i, t in enumerate(glued) if not (0 < i < len(glued) - 1 and _is_initial(t))]
        changed = len(parts) != len(glued)
    c = _identity_check(full_name(" ".join(parts), strict=strict), (0, 0, 0), "")
    if c is None:
        return None
    return c.tokens, c.words, tuple(written) if changed else ()


def _add_identity(out: list[NameCandidate], c: NameCandidate | None) -> None:
    if c is not None:
        out.append(c)


def _robot(local: str | None) -> bool:
    return local is not None and local.casefold().startswith(_ROBOT_LOCALS)


# The stretch before "<": back to the nearest delimiter on the line, or the quoted display
# name. The scan looks back at most 200 characters, so a long line stays linear.
def _before_angle(text: str, lt: int) -> tuple[str, int, bool] | None:
    floor = max(0, lt - 200)
    start = text.rfind("\n", floor, lt) + 1 or floor
    head = _POSTNOMINAL.sub("", text[start:lt].rstrip(" \t"))
    if not head:
        return None
    if head[-1] in "\"'":
        opening = head.rfind(head[-1], 0, len(head) - 1)
        return None if opening < 0 else (head[opening:], start + opening, True)
    i = len(head)
    while i > 0:
        ch = head[i - 1]
        if ch in ":;([\t\"'>" or (ch == "," and head[i : i + 1] == " "):
            break
        i -= 1
    return head[i:], start + i, False


# A git Author:, Co-authored-by:, Signed-off-by: or Committer: line that already gave a
# candidate is not read again.
def _angle_names(seg: Segment, out: list[NameCandidate], git: frozenset[Order]) -> None:
    text = seg.text
    done = (
        {m.end() - 1 for m in GIT_IDENTITY.finditer(text) if _order(seg, m.start(1)) in git}
        if git
        else set()
    )
    for m in _ANGLE_EMAIL.finditer(text):
        if m.start() in done or _robot(m.group("local")):
            continue
        got = _before_angle(text, m.start())
        if got is None:
            continue
        stretch, at, quoted = got
        order = _order(seg, at)
        if quoted:
            _add_identity(out, identity_name(stretch, True, order=order))
            continue
        words = stretch.split()[-10:]
        # A contact word or a header key in front of a name ("Ping Ana Ruiz", "Maintainer
        # Ana Ruiz") is never part of it, even where the rest would read as a longer name.
        while len(words) > 2 and (
            lx.key(words[0]) in _CONTACT_VERBS
            or lx.key(words[0]).removesuffix("s") in _HEADER_WORDS
        ):
            words = words[1:]
        while len(words) >= 2:
            c = identity_name(" ".join(words), order=order)
            if c is not None:
                out.append(c)
                break
            if not _droppable(words[0]):
                break
            words = words[1:]


# Words that may come before a name on an identity line ("Please email Ana Ruiz <...>").
# A capitalized word that is no sentence starter or contact verb belongs to the display name
# ("New York Times", "Data Protection Officer"), so nothing is dropped after it.
_CONTACT_VERBS = _keys(["contact", "email", "e-mail", "mail", "write", "ask", "ping", "cc", "via"])


def _droppable(word: str) -> bool:
    k = lx.key(word)
    if k in _CONTACT_VERBS or k in _SENTENCE_STARTERS:
        return True
    if lx.is_org_word(word) or lx.is_placeholder(word):
        return False
    return not word[:1].isupper()


def _mail_names(seg: Segment, out: list[NameCandidate]) -> None:
    text = seg.text
    for m in MAIL_HEADER.finditer(text):
        order = _order(seg, m.start("v"))
        for item in _MAIL_SPLIT.split(m.group("v")):
            found = list(_ANGLE_EMAIL.finditer(item))
            em = found[-1] if found else None
            if em is not None and not item[em.end() :].strip() and not _robot(em.group("local")):
                c = identity_name(item[: em.start()], True, order=order, rule="mail_list")
                _add_identity(out, c)


def _shortlog_names(seg: Segment, out: list[NameCandidate]) -> None:
    text = seg.text
    if "\t" in text:
        runs: list[list[re.Match[str]]] = []
        for m in SHORTLOG_LINE.finditer(text):
            prev = runs[-1][-1] if runs else None
            if prev is not None and text.find("\n", prev.end()) + 1 == m.start():
                runs[-1].append(m)
            else:
                runs.append([m])
        for run in runs:
            counts = [int(m.group("n")) for m in run]
            if len(run) < 2 or any(b > a for a, b in zip(counts, counts[1:], strict=False)):
                continue
            for m in run:
                c = identity_name(
                    m.group("v"), strict=False, order=_order(seg, m.start("v")), rule="shortlog"
                )
                _add_identity(out, c)
    # The name holds no "(", so a line matches only through its first "(" and the
    # "(N):" line end that follows it. Lines are read from those ends alone.
    last = -1
    for end in _SHORTLOG_END.finditer(text):
        start = text.rfind("\n", 0, end.start()) + 1
        if start == last:
            continue
        last = start
        hit = SHORTLOG_DEFAULT.match(text, start)
        if hit is not None:
            c = identity_name(
                hit.group("v"), strict=False, order=_order(seg, hit.start("v")), rule="shortlog"
            )
            _add_identity(out, c)


def _blame_names(seg: Segment, out: list[NameCandidate]) -> None:
    text = seg.text
    pats = (BLAME if "(" in text else None, PORCELAIN if "-mail <" in text else None)
    for pat in pats:
        if pat is None:
            continue
        for m in pat.finditer(text):
            c = identity_name(
                m.group("v"), strict=False, order=_order(seg, m.start("v")), rule="blame"
            )
            _add_identity(out, c)


def _scalar(value: str) -> str:
    v = _COMMENT.sub("", value).strip().rstrip(",").strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        v = v[1:-1].strip()
    return v


def _split_names(value: str, order: Order, rule: str, out: list[NameCandidate]) -> None:
    for item in _HEADER_SPLIT.split(value):
        _add_identity(out, identity_name(item, order=order, rule=rule))


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def _list_item(fields: dict[str, str], scalar: str | None, order: Order) -> NameCandidate | None:
    if scalar is not None:
        em = _ANGLE_EMAIL.search(scalar)
        name = scalar[: em.start()] if em is not None else scalar
        return identity_name(_scalar(name), order=order, rule="header_key")
    if "name" in fields:
        return identity_name(_scalar(fields["name"]), order=order, rule="header_key")
    given, family = fields.get("given-names"), fields.get("family-names")
    if given is None or family is None:
        return None
    return identity_name(f"{_scalar(given)} {_scalar(family)}", order=order, rule="json_pair")


# A key with an empty value reads the YAML list items below it, at the key's column or deeper:
# "- Name", "- Name <email>", "- name: Name" or a CITATION.cff "given-names"/"family-names"
# pair. The list ends at the first line that is neither a "- " item at that column nor
# deeper. Two keys at one column never read the same line, and a key's column is at most 30,
# so every line is read a bounded number of times.
def _yaml_list(
    seg: Segment, lines: Sequence[tuple[int, str]], at: int, col: int, out: list[NameCandidate]
) -> None:
    items: list[tuple[int, dict[str, str], str | None]] = []
    item_indent = -1
    for i in range(at + 1, len(lines)):
        off, line = lines[i]
        if not line.strip():
            continue
        ind = _indent(line)
        body = line.strip()
        dash = body.startswith("- ") or body == "-"
        if ind < col or (ind == col and not dash):
            break
        if dash and (not items or ind <= item_indent):
            item_indent = ind
            items.append((off, {}, None))
            body = body[2:].strip()
        elif not items or ind <= item_indent:
            break
        pm = _YAML_PAIR.fullmatch(body)
        _off, fields, scalar = items[-1]
        if pm is not None:
            fields[pm.group("k").casefold()] = pm.group("v") or ""
        elif body and scalar is None and not fields:
            items[-1] = (_off, fields, body)
    for off, fields, scalar in items:
        _add_identity(out, _list_item(fields, scalar, _order(seg, off)))


def _header_names(seg: Segment, out: list[NameCandidate]) -> None:
    text = seg.text
    lines: list[tuple[int, str]] = []
    starts: list[int] = []
    for m in HEADER_KEY.finditer(text):
        key = m.group("k").casefold()
        value = m.group("v").strip()
        if value:
            if key not in _LIST_WORDS:
                _split_names(_scalar(value), _order(seg, m.start("v")), "header_key", out)
            continue
        if not lines:
            lines = list(_lines(text))
            starts = [off for off, _ in lines]
        col = len(m.group("i")) + len(m.group("d") or "")
        _yaml_list(seg, lines, bisect.bisect_right(starts, m.start()) - 1, col, out)


_CSV_EMAIL_HEADS = frozenset({"email", "e-mail", "mail", "email address"})
_CSV_NAME_HEADS = frozenset(
    {"name", "full name", "full_name", "contact", "contact name", "customer", "customer name"}
)
_CSV_FIRST_HEADS = frozenset({"first name", "first_name", "firstname", "given name"})
_CSV_LAST_HEADS = frozenset({"last name", "last_name", "lastname", "surname", "family name"})


def _csv_delimiter(line: str) -> str | None:
    found = [(i, d) for d in ",;\t" if (i := line.find(d)) >= 0]
    return min(found)[1] if found else None


def _csv_row(line: str, delimiter: str) -> list[str]:
    try:
        return [
            f.strip() for f in next(csv.reader([line], delimiter=delimiter, skipinitialspace=True))
        ]
    except (csv.Error, StopIteration):
        return []


def _is_email(value: str) -> bool:
    return _EMAIL_FIELD.fullmatch(value) is not None


def _first_col(heads: Sequence[str], options: frozenset[str]) -> int | None:
    return next((i for i, h in enumerate(heads) if h in options), None)


def _csv_block(
    seg: Segment, block: Sequence[tuple[int, str]], delimiter: str, out: list[NameCandidate]
) -> None:
    rows = [(off, line, _csv_row(line, delimiter)) for off, line in block]
    heads = [f.casefold() for f in rows[0][2]]
    header = not any(_is_email(f) for f in rows[0][2]) and any(h in _CSV_EMAIL_HEADS for h in heads)
    name_col = first_col = last_col = None
    if header:
        name_col = _first_col(heads, _CSV_NAME_HEADS)
        if name_col is None:
            first_col = _first_col(heads, _CSV_FIRST_HEADS)
            last_col = _first_col(heads, _CSV_LAST_HEADS)
            if first_col is None or last_col is None:
                return
    for off, line, row in rows[1:] if header else rows:
        if not any(_is_email(f) for f in row):
            continue
        order = _order(seg, off)
        if name_col is not None:
            if name_col < len(row):
                field = row[name_col]
                quoted = f'"{field}"' in line
                _add_identity(out, identity_name(field, quoted, order=order, rule="csv"))
        elif first_col is not None and last_col is not None:
            if max(first_col, last_col) < len(row):
                name = f"{row[first_col]} {row[last_col]}"
                _add_identity(out, identity_name(name, order=order, rule="csv"))
        elif len(row) == 2 and _is_email(row[0]) != _is_email(row[1]):
            name = row[1] if _is_email(row[0]) else row[0]
            _add_identity(out, identity_name(name, order=order, rule="csv"))


# Only a block with a row whose field is exactly an email gives a name, and a line without
# ",", ";" or a tab never belongs to a block. So the blocks are worked out only in the runs of
# delimited lines around a line that can hold such a field, with the same result as reading
# every line.
def _csv_names(seg: Segment, out: list[NameCandidate]) -> None:
    text = seg.text
    if "@" not in text:
        return
    done = -1
    for at in _field_emails(text):
        if at < done:
            continue
        start = text.rfind("\n", 0, at + 1) + 1
        end = text.find("\n", at + 1)
        end = len(text) if end < 0 else end
        if not _has_delimiter(text, start, end):
            continue
        while start > 0:
            prev = text.rfind("\n", 0, start - 1) + 1
            if not _has_delimiter(text, prev, start - 1):
                break
            start = prev
        while end < len(text):
            nxt = text.find("\n", end + 1)
            nxt = len(text) if nxt < 0 else nxt
            if not _has_delimiter(text, end + 1, nxt):
                break
            end = nxt
        _csv_run(seg, text, start, end, out)
        done = end


# Start offsets of emails that may be a whole CSV field: only blanks stand between the email
# and a delimiter, a quote or the line end on each side. A quote right next to the email must
# itself sit next to blanks and a delimiter, the line end or another quote, or be a closing
# quote that csv.reader joins to email characters. So a JSON value such as "email": "a@b.c"
# fails, as its quote follows a colon. Every email that is a field after csv.reader and
# strip() passes; some that are not pass too, which only costs a read.
def _field_emails(text: str) -> Iterator[int]:
    at = text.find("@")
    while at >= 0:
        start = at
        while start > 0 and at - start < 65 and _LOCAL_CHAR.match(text, start - 1):
            start -= 1
        dm = _CSV_DOMAIN.match(text, at + 1)
        if (
            0 < at - start <= 64
            and dm is not None
            and _field_edge(text, start, -1)
            and _field_edge(text, dm.end(), 1)
        ):
            yield start
        at = text.find("@", at + 1)


def _field_edge(text: str, pos: int, step: int) -> bool:
    i = pos - 1 if step < 0 else pos
    if 0 <= i < len(text) and text[i] == '"':
        i += step
        if 0 <= i < len(text) and (text[i] == '"' or _LOCAL_CHAR.match(text, i)):
            return True
    while 0 <= i < len(text):
        ch = text[i]
        if ch in ',;\t"\n':
            return True
        if not ch.isspace():
            return False
        i += step
    return True


def _has_delimiter(text: str, start: int, end: int) -> bool:
    return any(text.find(d, start, end) >= 0 for d in ",;\t")


def _csv_run(seg: Segment, text: str, start: int, end: int, out: list[NameCandidate]) -> None:
    lines: list[tuple[int, str]] = []
    pos = start
    for line in text[start:end].split("\n"):
        lines.append((pos, line.rstrip("\r")))
        pos += len(line) + 1
    i = 0
    while i < len(lines):
        delimiter = _csv_delimiter(lines[i][1])
        if delimiter is None:
            i += 1
            continue
        j = i + 1
        while j < len(lines) and delimiter in lines[j][1]:
            j += 1
        block = lines[i:j]
        i = j
        if any("@" in line for _, line in block):
            _csv_block(seg, block, delimiter, out)


def _spellings(*snakes: str) -> frozenset[str]:
    out: set[str] = set()
    for s in snakes:
        parts = s.split("_")
        camel = parts[0] + "".join(p[:1].upper() + p[1:] for p in parts[1:])
        out |= {s, camel, camel[:1].upper() + camel[1:], "".join(parts)}
    return frozenset(out)


_FIRST_KEYS = _spellings("first_name", "given_name", "forename") | {"given-names"}
_LAST_KEYS = _spellings("last_name", "family_name", "surname") | {"family-names"}
_ID_NAME_KEYS = _spellings("full_name", "author_name", "sender_name", "given_name", "family_name")
_DISPLAY_KEYS = _spellings("display_name")
_EMAIL_KEYS = _spellings("email", "mail", "email_address", "address")
_HEADER_KEYS = _spellings(*_HEADER_WORDS)
_HEADER_PLURALS = _spellings(*(w + "s" for w in _HEADER_WORDS))
_ID_PARENTS = _spellings(
    "contact",
    "customer",
    "client",
    "person",
    "member",
    "employee",
    "assignee",
    "reviewer",
    "reporter",
    "recipient",
    "participant",
    "attendee",
    "organizer",
    "requester",
    "email_address",
    "cc",
    "bcc",
    "reply_to",
    "members",
    "attendees",
    "participants",
    "recipients",
    "maintainers",
    "authors",
    "contributors",
)
# Keys the text-level scan reads as a name of their own; user_name stays a parsed-JSON key.
_TEXT_NAME_KEYS = (_ID_NAME_KEYS | NAME_KEYS) - {"user_name"} - _DISPLAY_KEYS
_TEXT_PARENTS = _ID_PARENTS | NAME_PARENT_KEYS
_TEXT_KEY_HINT = re.compile(
    r"[\"'](?:"
    + "|".join(
        re.escape(k)
        for k in sorted(
            _TEXT_NAME_KEYS
            | _DISPLAY_KEYS
            | _HEADER_KEYS
            | _HEADER_PLURALS
            | _FIRST_KEYS
            | {"name"},
            key=lambda k: (-len(k), k),
        )
    )
    + r")\\?[\"']"
)


def _json_pair(
    first: str, last: str, order: Order, out: list[NameCandidate], rule: str = "json_pair"
) -> None:
    _add_identity(out, identity_name(f"{first.strip()} {last.strip()}", order=order, rule=rule))


def _json_object(members: dict[str, Segment], parent: str | None, out: list[NameCandidate]) -> None:
    email = any(k in _EMAIL_KEYS and _is_email(s.text.strip()) for k, s in members.items())
    first = next((k for k in members if k in _FIRST_KEYS), None)
    last = next((k for k in members if k in _LAST_KEYS), None)
    if first is not None and last is not None:
        _json_pair(members[first].text, members[last].text, _order(members[first], 0), out)
    for key, seg in members.items():
        order = _order(seg, 0)
        named = key not in NAME_KEYS and (
            key in _ID_NAME_KEYS
            or (key in _DISPLAY_KEYS and email)
            or (key == "name" and (email or parent in _ID_PARENTS))
        )
        if named:
            _add_identity(out, identity_name(seg.text, order=order, rule="json_name"))
        elif key in _HEADER_KEYS or key in _HEADER_PLURALS:
            _split_names(seg.text, order, "json_name", out)


def _json_names(segments: Sequence[Segment], out: list[NameCandidate]) -> None:
    objects: dict[tuple[str | int, ...], dict[str, Segment]] = {}
    for seg in segments:
        path = seg.key_path
        if not path:
            continue
        last = path[-1]
        if isinstance(last, str):
            objects.setdefault(path[:-1], {}).setdefault(last, seg)
        elif len(path) >= 2 and path[-2] in _HEADER_PLURALS:
            c = identity_name(seg.text, order=_order(seg, 0), rule="json_list")
            _add_identity(out, c)
    for path, members in objects.items():
        parent = next((k for k in reversed(path) if isinstance(k, str)), None)
        _json_object(members, parent, out)


@dataclass
class _Stretch:
    pairs: list[tuple[int, int, str, str]] = field(default_factory=list)
    parent: str | None = None
    opener: str = ""
    end: int = 0


# JSON inside string content: quoted pairs grouped by the stretch of text between brackets
# they sit in. A pair whose value opens an object or a list is that stretch's parent.
def _text_json(seg: Segment, out: list[NameCandidate]) -> None:
    text = seg.text
    if '":' not in text and "':" not in text:
        return
    # Every name here comes from a quoted key of these sets; without one there is nothing to do.
    if _TEXT_KEY_HINT.search(text) is None:
        return
    found = list(TEXT_PAIR.finditer(text))
    if not found:
        return
    brackets = [(m.start(), m.group()) for m in _BRACKET.finditer(text)]
    starts = [b for b, _ in brackets]
    stretches: dict[int, _Stretch] = {}

    def stretch(i: int) -> _Stretch:
        st = stretches.get(i)
        if st is None:
            st = stretches[i] = _Stretch()
            st.end = starts[i] if i < len(starts) else len(text)
            if i > 0:
                st.opener = brackets[i - 1][1]
        return st

    for m in found:
        key = m.group("k1") or m.group("k2") or m.group("k3") or ""
        opener = m.group("o")
        if opener is not None:
            stretch(bisect.bisect_right(starts, m.start("o"))).parent = key
            continue
        value = next(v for v in (m.group("v1"), m.group("v2"), m.group("v3")) if v is not None)
        stretch(bisect.bisect_right(starts, m.start())).pairs.append(
            (m.start(), m.end(), key, value)
        )
    for i, st in sorted(stretches.items()):
        if st.opener == "[" and st.parent in _HEADER_PLURALS:
            begin = starts[i - 1] + 1
            for q in _QUOTED.finditer(text, begin, st.end):
                value = next(v for v in q.groups() if v is not None)
                _add_identity(
                    out, identity_name(value, order=_order(seg, q.start()), rule="json_list")
                )
            continue
        _text_object(seg, st, out)


def _text_object(seg: Segment, st: _Stretch, out: list[NameCandidate]) -> None:
    parent = st.parent if st.opener == "{" else None
    for n, (start, _end, key, value) in enumerate(st.pairs):
        order = _order(seg, start)
        named = key in _TEXT_NAME_KEYS or (key == "name" and parent in _TEXT_PARENTS)
        if not named and (key in _DISPLAY_KEYS or key == "name"):
            named = _near(st.pairs, n, _email_pair) is not None
        if named:
            _add_identity(out, identity_name(value, order=order, rule="json_name"))
        elif key in _HEADER_KEYS or key in _HEADER_PLURALS:
            _split_names(value, order, "header_key", out)
        if key not in _FIRST_KEYS:
            continue
        last = _near(st.pairs, n, _last_pair)
        if last is not None:
            _json_pair(value, last[3], order, out)


_Pair = tuple[int, int, str, str]


def _email_pair(pair: _Pair) -> bool:
    return pair[2] in _EMAIL_KEYS and _is_email(pair[3].strip())


def _last_pair(pair: _Pair) -> bool:
    return pair[2] in _LAST_KEYS


# The nearest pair after or before pair n, at most 300 characters away, that pred accepts.
def _near(pairs: Sequence[_Pair], n: int, pred: Callable[[_Pair], bool]) -> _Pair | None:
    start, end = pairs[n][0], pairs[n][1]
    k = n + 1
    while k < len(pairs) and pairs[k][0] - end <= 300:
        if pred(pairs[k]):
            return pairs[k]
        k += 1
    k = n - 1
    while k >= 0 and start - pairs[k][1] <= 300:
        if pred(pairs[k]):
            return pairs[k]
        k -= 1
    return None


# Claude Code's Read output numbers each line ("     2→Ana Ruiz <ar@example.com>"). The line
# anchors read a view where the number and arrow are spaces, so every offset stays the same.
def _read_view(seg: Segment) -> Segment:
    if "→" not in seg.text:
        return seg
    view = _READ_PREFIX.sub(lambda m: " " * len(m.group()), seg.text)
    return seg if view == seg.text else replace(seg, text=view)


# A JSON document inside a JSON string keeps its line breaks and tabs as escapes ("17\\tAna
# Ruiz <ar@example.com>\\n"). The line anchors read a view where each string literal whose
# body holds a \\n or \\t escape is read as lines: both its quotes become newlines, \\n a
# space and a newline, \\t a tab and a space, \\r two spaces and \\" a space and a quote. An
# escaped backslash and every other escape stay as they are, and a literal with no closing
# quote runs to the next real newline or the end. Every offset stays the same. One pass over
# the tokens, so the time is linear in the text.
_ESCAPE_SPACES = {"\\n": " \n", "\\t": "\t ", "\\r": "  ", '\\"': ' "'}


def _escape_view(seg: Segment) -> Segment:
    text = seg.text
    if "\\n" not in text and "\\t" not in text:
        return seg
    chars: list[str] = []
    start = -1
    flagged = False
    pending: list[tuple[int, str]] = []
    for m in _ESCAPE_TOKEN.finditer(text):
        tok = m.group()
        if start < 0:
            if tok == '"':
                start, flagged, pending = m.start(), False, []
            continue
        if tok in ('"', "\n"):
            if flagged:
                _mark_literal(chars, text, start, m.start() if tok == '"' else -1, pending)
            start = -1
            continue
        if tok in ("\\n", "\\t"):
            flagged = True
        rep = _ESCAPE_SPACES.get(tok)
        if rep is not None:
            pending.append((m.start(), rep))
    if start >= 0 and flagged:
        _mark_literal(chars, text, start, -1, pending)
    if not chars:
        return seg
    return replace(seg, text="".join(chars))


def _mark_literal(
    chars: list[str], text: str, start: int, end: int, pending: Sequence[tuple[int, str]]
) -> None:
    if not chars:
        chars.extend(text)
    chars[start] = "\n"
    if end >= 0:
        chars[end] = "\n"
    for i, rep in pending:
        chars[i : i + 2] = rep


def _identity_lines(
    seg: Segment, out: list[NameCandidate], git: frozenset[Order] = frozenset()
) -> None:
    raw = _read_view(seg)
    base = len(out)
    _line_readers(raw, out, git, text_json=True)
    view = _escape_view(raw)
    if view is raw:
        return
    # The view splits a real line at the quotes of a literal with an escape, so the readers
    # read the raw text as well and keep every candidate either reading gives, once.
    mid = len(out)
    _line_readers(view, out, git, text_json=False)
    seen = set(out[base:mid])
    out[mid:] = [c for c in dict.fromkeys(out[mid:]) if c not in seen]


def _line_readers(
    seg: Segment, out: list[NameCandidate], git: frozenset[Order], *, text_json: bool
) -> None:
    text = seg.text
    if "<" in text:
        _angle_names(seg, out, git)
        if ":" in text:
            _mail_names(seg, out)
    _shortlog_names(seg, out)
    _blame_names(seg, out)
    if ":" in text:
        _header_names(seg, out)
        if text_json:
            _text_json(seg, out)
    _csv_names(seg, out)


def capture(segments: Sequence[Segment]) -> Captures:
    caps = Captures()
    live = [s for s in segments if not s.opaque and not s.structural]
    capitalized: set[str] = set()
    spellings = Spellings()
    for seg in live:
        if seg.zone == "conversation":
            _cue_names(seg, caps.names)
            _signatures(seg, caps.names)
        before = len(caps.names)
        _git_names(seg, caps.names)
        git = frozenset(c.order for c in caps.names[before:])
        _json_field(seg, caps.names)
        _identity_lines(seg, caps.names, git)
        _machine(seg, caps)
        _capitalized(seg.text, capitalized, spellings)
    _speaker_labels(live, caps.names)
    _json_names(live, caps.names)
    caps.names.sort(key=lambda c: c.order)
    caps.capitalized = frozenset(capitalized)
    caps.written = spellings.written()
    _identity_shape.cache_clear()
    return caps
